# cmcc_caculator

用 Rust 实现的 PPP CHAP 六位数字密码计算器。
暴力计算光猫完成配置之后抓包获取到的challenge和response来得到6位数字密码，从而避免重置光猫；其他类型未测试。

> 测试环境： 
> 光猫：中兴GS3150（硬件V1.0，软件V2.1.0） 
> 运营商：湖南移动 
> 抓包：tshark > pcapng

请仅对自己拥有或获准测试的网络数据使用本工具。

## 编译

```shell
cargo build --release
```

生成的程序位于 `target/release/cmcc_caculator`。

## 交互输入

不带参数运行后，依次输入 Challenge 和 Target。手动模式的 CHAP ID 默认是 `01`。

```shell
./target/release/cmcc_caculator
```

也可以直接通过参数传入：

```shell
./target/release/cmcc_caculator \
  --challenge xxxxxxxxx \
  --response xxxxxxxxx
```

若 CHAP ID 不是 `01`，增加 `--chap-id`：

```shell
./target/release/cmcc_caculator --challenge <HEX> --response <HEX> --chap-id 02
```

## 从抓包提取

需要抓包数据内有PPP CHAP Challenge/Response。

```shell
./target/release/cmcc_caculator --pcap ./caped.pcapng
```

程序会从配对的CHAP Challenge/Response中同时提取CHAP ID、Challenge和Response。若文件中有多组不同的认证，默认使用最后一组，也可选择指定组：

```shell
./target/release/cmcc_caculator --pcap ./capture.pcapng --exchange 1
```

查看完整帮助：

```shell
./target/release/cmcc_caculator --help
```
