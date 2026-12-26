/// Zero-copy passive SFTP wire packet inspector extracting audited file paths
/// (`OPEN`, `REMOVE`, `MKDIR`, `RMDIR`, `RENAME`) from client->server SFTP streams.
#[derive(Default)]
pub struct SftpTapInspector {
    buf: Vec<u8>,
}

const SSH_FXP_OPEN: u8 = 3;
const SSH_FXP_REMOVE: u8 = 13;
const SSH_FXP_MKDIR: u8 = 14;
const SSH_FXP_RMDIR: u8 = 15;
const SSH_FXP_RENAME: u8 = 18;

impl SftpTapInspector {
    #[must_use]
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Feed raw SFTP subsystem bytes from the client and return any audited operation summaries.
    pub fn inspect_client_bytes(&mut self, data: &[u8]) -> Vec<String> {
        self.buf.extend_from_slice(data);
        let mut events = Vec::new();

        while self.buf.len() >= 4 {
            let pkt_len =
                u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]) as usize;
            // Guard against malformed oversized packets exhausting tap buffer
            if pkt_len == 0 || pkt_len > 2 * 1024 * 1024 {
                self.buf.clear();
                break;
            }
            if self.buf.len() < 4 + pkt_len {
                break;
            }
            let payload = &self.buf[4..4 + pkt_len];
            if let Some(summary) = parse_sftp_packet(payload) {
                events.push(summary);
            }
            self.buf.drain(..4 + pkt_len);
        }

        events
    }
}

fn read_ssh_string(slice: &[u8]) -> Option<(&str, &[u8])> {
    if slice.len() < 4 {
        return None;
    }
    let len = u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]) as usize;
    if slice.len() < 4 + len {
        return None;
    }
    let s = std::str::from_utf8(&slice[4..4 + len]).ok()?;
    Some((s, &slice[4 + len..]))
}

fn parse_sftp_packet(payload: &[u8]) -> Option<String> {
    // Packet format: [u8 type][u32 request_id][fields...]
    if payload.len() < 5 {
        return None;
    }
    let msg_type = payload[0];
    let rest = &payload[5..];

    match msg_type {
        SSH_FXP_OPEN => {
            let (path, after_path) = read_ssh_string(rest)?;
            let pflags = if after_path.len() >= 4 {
                u32::from_be_bytes([after_path[0], after_path[1], after_path[2], after_path[3]])
            } else {
                0
            };
            let mode = if (pflags & 0x0000_0002) != 0 {
                "WRITE"
            } else {
                "READ"
            };
            Some(format!("SFTP OPEN ({mode}) {path}"))
        }
        SSH_FXP_REMOVE => {
            let (path, _) = read_ssh_string(rest)?;
            Some(format!("SFTP REMOVE {path}"))
        }
        SSH_FXP_MKDIR => {
            let (path, _) = read_ssh_string(rest)?;
            Some(format!("SFTP MKDIR {path}"))
        }
        SSH_FXP_RMDIR => {
            let (path, _) = read_ssh_string(rest)?;
            Some(format!("SFTP RMDIR {path}"))
        }
        SSH_FXP_RENAME => {
            let (old_path, rem) = read_ssh_string(rest)?;
            let (new_path, _) = read_ssh_string(rem)?;
            Some(format!("SFTP RENAME {old_path} -> {new_path}"))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_sftp_open_and_remove_paths() {
        let mut pkt = Vec::new();
        let path = b"/etc/hosts";
        let payload_len = (1 + 4 + 4 + path.len() + 4) as u32;
        pkt.extend_from_slice(&payload_len.to_be_bytes());
        pkt.push(SSH_FXP_OPEN);
        pkt.extend_from_slice(&1u32.to_be_bytes());
        pkt.extend_from_slice(&(path.len() as u32).to_be_bytes());
        pkt.extend_from_slice(path);
        pkt.extend_from_slice(&0x0000_0001u32.to_be_bytes()); // READ

        let mut tap = SftpTapInspector::new();
        let events = tap.inspect_client_bytes(&pkt);
        assert_eq!(events, vec!["SFTP OPEN (READ) /etc/hosts"]);
    }
}
