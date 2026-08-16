mod pcap;

use md5::{Digest, Md5};
use std::env;
use std::ffi::OsString;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

const HELP: &str = r#"cmcc_caculator - PPP CHAP 六位数字密码计算器

用法:
  cmcc_caculator
  cmcc_caculator --challenge HEX --response HEX [--chap-id HEX]
  cmcc_caculator --pcap FILE [--exchange N]

输入方式:
  不带参数                 交互输入 Challenge 和 Response
  -c, --challenge HEX      CHAP Challenge（十六进制）
  -t, --response HEX       CHAP Response 摘要（16 字节十六进制）
  -i, --chap-id HEX        CHAP Identifier，手动模式默认 01
  -p, --pcap FILE          从 pcap/pcapng 中提取 CHAP Challenge/Response
      --exchange N         抓包内有多组认证时选择第 N 组，默认最后一组
  -h, --help               显示帮助

HEX 可以包含空格、冒号或连字符，例如 8f:4e:e8:28...。
搜索范围：000000-999999，只匹配第一次成功结果
"#;

enum Command {
    Help,
    Run(Config),
}

#[derive(Default)]
struct Config {
    challenge: Option<String>,
    response: Option<String>,
    chap_id: Option<String>,
    pcap: Option<PathBuf>,
    exchange: Option<usize>,
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("错误: {error}");
            eprintln!("使用 --help 查看用法。");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let command = parse_args(env::args_os().skip(1).collect())?;
    let Command::Run(mut config) = command else {
        print!("{HELP}");
        return Ok(());
    };

    let (chap_id, challenge, response) = if let Some(path) = config.pcap {
        if config.challenge.is_some() || config.response.is_some() || config.chap_id.is_some() {
            return Err("--pcap 不能与 --challenge、--response 或 --chap-id 同时使用".to_owned());
        }
        let exchanges = pcap::extract(&path)?;
        let selected = match config.exchange {
            Some(index) if index == 0 || index > exchanges.len() => {
                return Err(format!(
                    "--exchange 超出范围：抓包中共有 {} 组认证",
                    exchanges.len()
                ));
            }
            Some(index) => index - 1,
            None => exchanges.len() - 1,
        };
        let exchange = &exchanges[selected];
        println!(
            "已从 {} 提取第 {}/{} 组 CHAP 认证（Challenge 数据包 #{}, Response 数据包 #{}）",
            path.display(),
            selected + 1,
            exchanges.len(),
            exchange.challenge_packet,
            exchange.response_packet
        );
        (
            exchange.chap_id,
            exchange.challenge.clone(),
            exchange.response,
        )
    } else {
        if config.exchange.is_some() {
            return Err("--exchange 只能与 --pcap 一起使用".to_owned());
        }
        let challenge_text = match config.challenge.take() {
            Some(value) => value,
            None => prompt("Challenge (HEX): ")?,
        };
        let response_text = match config.response.take() {
            Some(value) => value,
            None => prompt("Response (HEX): ")?,
        };
        let chap_id_text = config.chap_id.as_deref().unwrap_or("01");
        let challenge = parse_hex(&challenge_text, "Challenge")?;
        if challenge.is_empty() {
            return Err("Challenge 不能为空".to_owned());
        }
        let response_vec = parse_hex(&response_text, "Response")?;
        let response: [u8; 16] = response_vec.try_into().map_err(|value: Vec<u8>| {
            format!("Response 必须为 16 字节，当前为 {} 字节", value.len())
        })?;
        let chap_id_vec = parse_hex(chap_id_text, "CHAP ID")?;
        let [chap_id]: [u8; 1] = chap_id_vec.try_into().map_err(|value: Vec<u8>| {
            format!("CHAP ID 必须为 1 字节，当前为 {} 字节", value.len())
        })?;
        (chap_id, challenge, response   )
    };

    println!("CHAP ID  : {chap_id:02x}");
    println!("Challenge: {}", encode_hex(&challenge));
    println!("Response : {}", encode_hex(&response));
    println!("正在搜索 000000 到 999999...");

    match find_password(chap_id, &challenge, &response) {
        Some(password) => println!("找到密码: {password}"),
        None => println!("没有找到匹配的六位数字密码"),
    }
    Ok(())
}

fn parse_args(args: Vec<OsString>) -> Result<Command, String> {
    let mut config = Config::default();
    let mut index = 0usize;
    while index < args.len() {
        let option = args[index]
            .to_str()
            .ok_or_else(|| "选项名称不是有效的 Unicode".to_owned())?;
        match option {
            "-h" | "--help" => return Ok(Command::Help),
            "-c" | "--challenge" => {
                config.challenge = Some(next_utf8_value(&args, &mut index, option)?);
            }
            "-r" | "--response" => {
                config.response = Some(next_utf8_value(&args, &mut index, option)?);
            }
            "-i" | "--chap-id" => {
                config.chap_id = Some(next_utf8_value(&args, &mut index, option)?);
            }
            "-p" | "--pcap" => {
                index += 1;
                let value = args
                    .get(index)
                    .ok_or_else(|| format!("{option} 缺少文件路径"))?;
                config.pcap = Some(PathBuf::from(value));
            }
            "--exchange" => {
                let value = next_utf8_value(&args, &mut index, option)?;
                config.exchange = Some(
                    value
                        .parse::<usize>()
                        .map_err(|_| format!("--exchange 必须是正整数，当前为 {value:?}"))?,
                );
            }
            _ => return Err(format!("未知选项: {option}")),
        }
        index += 1;
    }
    Ok(Command::Run(config))
}

fn next_utf8_value(args: &[OsString], index: &mut usize, option: &str) -> Result<String, String> {
    *index += 1;
    args.get(*index)
        .ok_or_else(|| format!("{option} 缺少参数值"))?
        .to_str()
        .map(str::to_owned)
        .ok_or_else(|| format!("{option} 的参数值不是有效的 Unicode"))
}

fn prompt(label: &str) -> Result<String, String> {
    print!("{label}");
    io::stdout()
        .flush()
        .map_err(|error| format!("无法输出提示: {error}"))?;
    let mut input = String::new();
    io::stdin()
        .read_line(&mut input)
        .map_err(|error| format!("无法读取输入: {error}"))?;
    Ok(input.trim().to_owned())
}

fn parse_hex(input: &str, field: &str) -> Result<Vec<u8>, String> {
    let trimmed = input.trim();
    let value = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let compact: String = value
        .chars()
        .filter(|character| character.is_ascii_hexdigit())
        .collect();
    if value.chars().any(|character| {
        !character.is_ascii_hexdigit()
            && !character.is_ascii_whitespace()
            && !matches!(character, ':' | '-' | '_')
    }) {
        return Err(format!("{field} 包含无效的十六进制字符"));
    }
    if !compact.len().is_multiple_of(2) {
        return Err(format!("{field} 的十六进制位数必须为偶数"));
    }
    compact
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let text = std::str::from_utf8(pair).expect("ASCII hex pair");
            u8::from_str_radix(text, 16).map_err(|_| format!("{field} 包含无效的十六进制字符"))
        })
        .collect()
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        write!(output, "{byte:02x}").expect("writing to String cannot fail");
    }
    output
}

fn find_password(chap_id: u8, challenge: &[u8], response: &[u8; 16]) -> Option<String> {
    let mut input = Vec::with_capacity(1 + 6 + challenge.len());
    input.push(chap_id);
    input.extend_from_slice(b"000000");
    input.extend_from_slice(challenge);

    for candidate in 0..1_000_000u32 {
        write_six_digits(candidate, &mut input[1..7]);
        if Md5::digest(&input)[..] == response[..] {
            return Some(String::from_utf8(input[1..7].to_vec()).expect("ASCII password"));
        }
    }
    None
}

fn write_six_digits(mut value: u32, output: &mut [u8]) {
    debug_assert_eq!(output.len(), 6);
    for digit in output.iter_mut().rev() {
        *digit = b'0' + (value % 10) as u8;
        value /= 10;
    }
}

#[cfg(test)]
mod tests {
    use super::{find_password, parse_hex, write_six_digits};
    use md5::{Digest, Md5};

    #[test]
    fn parses_separated_hex() {
        assert_eq!(
            parse_hex("0x8f:4E-e8 28", "test").unwrap(),
            [0x8f, 0x4e, 0xe8, 0x28]
        );
        assert!(parse_hex("123", "test").is_err());
        assert!(parse_hex("12zz", "test").is_err());
    }

    #[test]
    fn writes_zero_padded_password() {
        let mut output = [0u8; 6];
        write_six_digits(42, &mut output);
        assert_eq!(&output, b"000042");
        write_six_digits(999_999, &mut output);
        assert_eq!(&output, b"999999");
    }

    #[test]
    fn finds_known_password() {
        let challenge = [0x11, 0x22, 0x33];
        let mut input = vec![1];
        input.extend_from_slice(b"000042");
        input.extend_from_slice(&challenge);
        let response: [u8; 16] = Md5::digest(&input).into();
        assert_eq!(
            find_password(1, &challenge, &response).as_deref(),
            Some("000042")
        );
    }
}
