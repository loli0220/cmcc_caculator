use pcap_file::pcap::PcapReader;
use pcap_file::pcapng::{Block, PcapNgReader};
use std::collections::HashMap;
use std::fs;
use std::io::Cursor;
use std::path::Path;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChapExchange {
    pub chap_id: u8,
    pub challenge: Vec<u8>,
    pub response: [u8; 16],
    pub challenge_packet: usize,
    pub response_packet: usize,
}

#[derive(Debug)]
enum ChapMessage<'a> {
    Challenge { id: u8, value: &'a [u8] },
    Response { id: u8, value: &'a [u8] },
}

pub fn extract(path: &Path) -> Result<Vec<ChapExchange>, String> {
    let bytes =
        fs::read(path).map_err(|error| format!("无法读取抓包文件 {}: {error}", path.display()))?;
    extract_from_bytes(&bytes)
}

fn extract_from_bytes(bytes: &[u8]) -> Result<Vec<ChapExchange>, String> {
    if bytes.starts_with(&[0x0a, 0x0d, 0x0d, 0x0a]) {
        parse_pcapng(bytes)
    } else if matches!(
        bytes.get(..4),
        Some(
            [0xd4, 0xc3, 0xb2, 0xa1]
                | [0xa1, 0xb2, 0xc3, 0xd4]
                | [0x4d, 0x3c, 0xb2, 0xa1]
                | [0xa1, 0xb2, 0x3c, 0x4d]
        )
    ) {
        parse_pcap(bytes)
    } else {
        Err("文件不是受支持的 pcap 或 pcapng 格式".to_owned())
    }
}

fn parse_pcap(bytes: &[u8]) -> Result<Vec<ChapExchange>, String> {
    let mut reader = PcapReader::new(Cursor::new(bytes))
        .map_err(|error| format!("pcap 文件头解析失败: {error}"))?;
    let link_type = reader.header().datalink.into();
    let mut tracker = ExchangeTracker::default();
    let mut packet_index = 0usize;

    while let Some(packet) = reader.next_raw_packet() {
        packet_index += 1;
        let packet =
            packet.map_err(|error| format!("pcap 第 {packet_index} 个数据包解析失败: {error}"))?;
        tracker.inspect(&packet.data, link_type, packet_index);
    }

    tracker.finish()
}

fn parse_pcapng(bytes: &[u8]) -> Result<Vec<ChapExchange>, String> {
    let mut reader = PcapNgReader::new(Cursor::new(bytes))
        .map_err(|error| format!("pcapng 文件头解析失败: {error}"))?;
    let mut tracker = ExchangeTracker::default();
    let mut interfaces = Vec::<u32>::new();
    let mut block_index = 1usize;
    let mut packet_index = 0usize;

    while let Some(block) = reader.next_block() {
        block_index += 1;
        let block =
            block.map_err(|error| format!("pcapng 第 {block_index} 个块解析失败: {error}"))?;

        match block {
            Block::SectionHeader(_) => interfaces.clear(),
            Block::InterfaceDescription(interface) => {
                interfaces.push(interface.linktype.into());
            }
            Block::EnhancedPacket(packet) => {
                let interface_id = packet.interface_id as usize;
                let link_type = *interfaces
                    .get(interface_id)
                    .ok_or_else(|| format!("pcapng 引用了不存在的网络接口 {interface_id}"))?;
                packet_index += 1;
                tracker.inspect(&packet.data, link_type, packet_index);
            }
            Block::Packet(packet) => {
                let interface_id = packet.interface_id as usize;
                let link_type = *interfaces
                    .get(interface_id)
                    .ok_or_else(|| format!("pcapng 引用了不存在的网络接口 {interface_id}"))?;
                packet_index += 1;
                tracker.inspect(&packet.data, link_type, packet_index);
            }
            Block::SimplePacket(packet) => {
                let link_type = *interfaces
                    .first()
                    .ok_or_else(|| "pcapng Simple Packet Block 之前没有接口定义".to_owned())?;
                packet_index += 1;
                tracker.inspect(&packet.data, link_type, packet_index);
            }
            _ => {}
        }
    }

    tracker.finish()
}

#[derive(Default)]
struct ExchangeTracker {
    challenges: HashMap<u8, (Vec<u8>, usize)>,
    exchanges: Vec<ChapExchange>,
    saw_supported_link: bool,
}

impl ExchangeTracker {
    fn inspect(&mut self, packet: &[u8], link_type: u32, packet_index: usize) {
        let message = match link_type {
            1 => {
                self.saw_supported_link = true;
                parse_ethernet(packet)
            }
            9 => {
                self.saw_supported_link = true;
                parse_ppp(packet)
            }
            50 => {
                self.saw_supported_link = true;
                parse_ppp_serial(packet)
            }
            51 => {
                self.saw_supported_link = true;
                parse_pppoe(packet)
            }
            113 => {
                self.saw_supported_link = true;
                parse_linux_sll(packet)
            }
            276 => {
                self.saw_supported_link = true;
                parse_linux_sll2(packet)
            }
            _ => None,
        };

        match message {
            Some(ChapMessage::Challenge { id, value }) => {
                self.challenges.insert(id, (value.to_vec(), packet_index));
            }
            Some(ChapMessage::Response { id, value }) if value.len() == 16 => {
                if let Some((challenge, challenge_packet)) = self.challenges.get(&id) {
                    let response: [u8; 16] = value.try_into().expect("checked CHAP digest size");
                    let exchange = ChapExchange {
                        chap_id: id,
                        challenge: challenge.clone(),
                        response,
                        challenge_packet: *challenge_packet,
                        response_packet: packet_index,
                    };
                    if !self.exchanges.iter().any(|existing| {
                        existing.chap_id == exchange.chap_id
                            && existing.challenge == exchange.challenge
                            && existing.response == exchange.response
                    }) {
                        self.exchanges.push(exchange);
                    }
                }
            }
            _ => {}
        }
    }

    fn finish(self) -> Result<Vec<ChapExchange>, String> {
        if !self.saw_supported_link {
            return Err(
                "抓包的链路层类型暂不支持（支持 Ethernet、PPP、PPPoE、Linux SLL/SLL2）".to_owned(),
            );
        }
        if self.exchanges.is_empty() {
            Err("抓包中没有找到可配对的 PPP CHAP Challenge/Response".to_owned())
        } else {
            Ok(self.exchanges)
        }
    }
}

fn parse_ethernet(packet: &[u8]) -> Option<ChapMessage<'_>> {
    if packet.len() < 14 {
        return None;
    }
    let mut ether_type = u16::from_be_bytes(packet[12..14].try_into().ok()?);
    let mut offset = 14usize;
    while matches!(ether_type, 0x8100 | 0x88a8 | 0x9100 | 0x9200) {
        if packet.len() < offset + 4 {
            return None;
        }
        ether_type = u16::from_be_bytes(packet[offset + 2..offset + 4].try_into().ok()?);
        offset += 4;
    }
    match ether_type {
        0x8864 => parse_pppoe(&packet[offset..]),
        _ => None,
    }
}

fn parse_linux_sll(packet: &[u8]) -> Option<ChapMessage<'_>> {
    if packet.len() < 16 {
        return None;
    }
    let protocol = u16::from_be_bytes(packet[14..16].try_into().ok()?);
    (protocol == 0x8864)
        .then(|| parse_pppoe(&packet[16..]))
        .flatten()
}

fn parse_linux_sll2(packet: &[u8]) -> Option<ChapMessage<'_>> {
    if packet.len() < 20 {
        return None;
    }
    let protocol = u16::from_be_bytes(packet[0..2].try_into().ok()?);
    (protocol == 0x8864)
        .then(|| parse_pppoe(&packet[20..]))
        .flatten()
}

fn parse_pppoe(packet: &[u8]) -> Option<ChapMessage<'_>> {
    if packet.len() < 6 || packet[1] != 0x00 {
        return None;
    }
    let payload_len = u16::from_be_bytes(packet[4..6].try_into().ok()?) as usize;
    let end = 6usize.checked_add(payload_len)?;
    if end > packet.len() {
        return None;
    }
    parse_ppp(&packet[6..end])
}

fn parse_ppp_serial(packet: &[u8]) -> Option<ChapMessage<'_>> {
    if packet.starts_with(&[0xff, 0x03]) {
        parse_ppp(&packet[2..])
    } else {
        parse_ppp(packet)
    }
}

fn parse_ppp(mut packet: &[u8]) -> Option<ChapMessage<'_>> {
    if packet.starts_with(&[0xff, 0x03]) {
        packet = &packet[2..];
    }
    if packet.is_empty() {
        return None;
    }
    let (protocol, payload_offset) = if packet[0] & 1 == 1 {
        (packet[0] as u16, 1)
    } else {
        if packet.len() < 2 {
            return None;
        }
        (u16::from_be_bytes([packet[0], packet[1]]), 2)
    };
    (protocol == 0xc223)
        .then(|| parse_chap(&packet[payload_offset..]))
        .flatten()
}

fn parse_chap(packet: &[u8]) -> Option<ChapMessage<'_>> {
    if packet.len() < 5 {
        return None;
    }
    let declared_len = u16::from_be_bytes(packet[2..4].try_into().ok()?) as usize;
    if declared_len < 5 || declared_len > packet.len() {
        return None;
    }
    let value_len = packet[4] as usize;
    if value_len == 0 || 5usize.checked_add(value_len)? > declared_len {
        return None;
    }
    let value = &packet[5..5 + value_len];
    match packet[0] {
        1 => Some(ChapMessage::Challenge {
            id: packet[1],
            value,
        }),
        2 => Some(ChapMessage::Response {
            id: packet[1],
            value,
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{ChapMessage, extract_from_bytes, parse_ethernet};

    fn ethernet_chap(code: u8, id: u8, value: &[u8]) -> Vec<u8> {
        let chap_len = 5 + value.len();
        let pppoe_len = chap_len + 2;
        let mut packet = vec![0u8; 12];
        packet.extend_from_slice(&0x8100u16.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&0x8864u16.to_be_bytes());
        packet.extend_from_slice(&[0x11, 0x00, 0x12, 0x34]);
        packet.extend_from_slice(&(pppoe_len as u16).to_be_bytes());
        packet.extend_from_slice(&0xc223u16.to_be_bytes());
        packet.extend_from_slice(&[code, id]);
        packet.extend_from_slice(&(chap_len as u16).to_be_bytes());
        packet.push(value.len() as u8);
        packet.extend_from_slice(value);
        packet
    }

    fn append_pcapng_block(output: &mut Vec<u8>, block_type: u32, body: &[u8]) {
        let padded_body_len = (body.len() + 3) & !3;
        let block_len = 12 + padded_body_len;
        output.extend_from_slice(&block_type.to_le_bytes());
        output.extend_from_slice(&(block_len as u32).to_le_bytes());
        output.extend_from_slice(body);
        output.resize(output.len() + padded_body_len - body.len(), 0);
        output.extend_from_slice(&(block_len as u32).to_le_bytes());
    }

    #[test]
    fn parses_vlan_pppoe_chap() {
        let value = [0x55; 16];
        let packet = ethernet_chap(1, 7, &value);
        match parse_ethernet(&packet) {
            Some(ChapMessage::Challenge { id, value: parsed }) => {
                assert_eq!(id, 7);
                assert_eq!(parsed, value);
            }
            other => panic!("unexpected parse result: {other:?}"),
        }
    }

    #[test]
    fn extracts_exchange_from_classic_pcap() {
        let challenge = ethernet_chap(1, 1, &[0x11; 16]);
        let response = ethernet_chap(2, 1, &[0x22; 16]);
        let mut pcap = Vec::new();
        pcap.extend_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1]);
        pcap.extend_from_slice(&2u16.to_le_bytes());
        pcap.extend_from_slice(&4u16.to_le_bytes());
        pcap.extend_from_slice(&[0u8; 8]);
        pcap.extend_from_slice(&65535u32.to_le_bytes());
        pcap.extend_from_slice(&1u32.to_le_bytes());
        for packet in [&challenge, &response] {
            pcap.extend_from_slice(&[0u8; 8]);
            pcap.extend_from_slice(&(packet.len() as u32).to_le_bytes());
            pcap.extend_from_slice(&(packet.len() as u32).to_le_bytes());
            pcap.extend_from_slice(packet);
        }

        let exchanges = extract_from_bytes(&pcap).expect("extract synthetic pcap");
        assert_eq!(exchanges.len(), 1);
        assert_eq!(exchanges[0].chap_id, 1);
        assert_eq!(exchanges[0].challenge, [0x11; 16]);
        assert_eq!(exchanges[0].response, [0x22; 16]);
        assert_eq!(exchanges[0].challenge_packet, 1);
        assert_eq!(exchanges[0].response_packet, 2);
    }

    #[test]
    fn extracts_exchange_from_pcapng() {
        let challenge = ethernet_chap(1, 9, &[0xaa; 16]);
        let response = ethernet_chap(2, 9, &[0xbb; 16]);
        let mut pcapng = Vec::new();

        let mut section = Vec::new();
        section.extend_from_slice(&0x1a2b3c4du32.to_le_bytes());
        section.extend_from_slice(&1u16.to_le_bytes());
        section.extend_from_slice(&0u16.to_le_bytes());
        section.extend_from_slice(&u64::MAX.to_le_bytes());
        append_pcapng_block(&mut pcapng, 0x0a0d0d0a, &section);

        let mut interface = Vec::new();
        interface.extend_from_slice(&1u16.to_le_bytes());
        interface.extend_from_slice(&0u16.to_le_bytes());
        interface.extend_from_slice(&65535u32.to_le_bytes());
        append_pcapng_block(&mut pcapng, 1, &interface);

        for packet in [&challenge, &response] {
            let mut enhanced_packet = vec![0u8; 12];
            enhanced_packet.extend_from_slice(&(packet.len() as u32).to_le_bytes());
            enhanced_packet.extend_from_slice(&(packet.len() as u32).to_le_bytes());
            enhanced_packet.extend_from_slice(packet);
            append_pcapng_block(&mut pcapng, 6, &enhanced_packet);
        }

        let exchanges = extract_from_bytes(&pcapng).expect("extract synthetic pcapng");
        assert_eq!(exchanges.len(), 1);
        assert_eq!(exchanges[0].chap_id, 9);
        assert_eq!(exchanges[0].challenge, [0xaa; 16]);
        assert_eq!(exchanges[0].response, [0xbb; 16]);
    }
}
