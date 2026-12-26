use vte::{Params, Parser, Perform};

/// Stateful terminal line tracker combining `vte::Parser` PTY stdout snapshots
/// with stdin keystroke tracking so Tab-completion, backspaces, cursor motion,
/// and Ctrl-U/Ctrl-W edits resolve accurately to the real executed command.
pub struct TerminalCommandTracker {
    parser: Parser,
    screen: LineScreenState,
    in_escape_seq: bool,
    stdin_buf: Vec<char>,
    stdin_cursor: usize,
}

#[derive(Default)]
struct LineScreenState {
    line: Vec<char>,
    cursor: usize,
    saw_newline_since_prompt: bool,
}

impl LineScreenState {
    fn reset_line(&mut self) {
        self.line.clear();
        self.cursor = 0;
        self.saw_newline_since_prompt = true;
    }

    fn current_text(&self) -> String {
        self.line.iter().collect()
    }
}

impl Perform for LineScreenState {
    fn print(&mut self, c: char) {
        if self.cursor >= self.line.len() {
            if self.cursor > self.line.len() {
                self.line.resize(self.cursor, ' ');
            }
            self.line.push(c);
        } else {
            self.line[self.cursor] = c;
        }
        self.cursor += 1;
    }

    fn execute(&mut self, byte: u8) {
        match byte {
            // Backspace (BS)
            0x08 => {
                self.cursor = self.cursor.saturating_sub(1);
            }
            // Carriage return (CR)
            0x0d => {
                self.cursor = 0;
            }
            // Line feed (LF) / Vertical tab / Form feed -> new line started
            0x0a..=0x0c => {
                self.reset_line();
            }
            _ => {}
        }
    }

    fn csi_dispatch(
        &mut self,
        params: &Params,
        _intermediates: &[u8],
        _ignore: bool,
        action: char,
    ) {
        let first_param = params
            .iter()
            .next()
            .and_then(|p| p.first().copied())
            .unwrap_or(0) as usize;
        let count = first_param.max(1);

        match action {
            // Cursor Left (CUB)
            'D' => {
                self.cursor = self.cursor.saturating_sub(count);
            }
            // Cursor Right (CUF)
            'C' => {
                self.cursor = self.cursor.saturating_add(count);
            }
            // Erase in Line (EL): 0 = cursor to EOL, 1 = start to cursor, 2 = whole line
            'K' => match first_param {
                0 => {
                    if self.cursor < self.line.len() {
                        self.line.truncate(self.cursor);
                    }
                }
                2 => {
                    self.line.clear();
                    self.cursor = 0;
                }
                _ => {}
            },
            // Delete Characters (DCH)
            'P' => {
                if self.cursor < self.line.len() {
                    let end = (self.cursor + count).min(self.line.len());
                    self.line.drain(self.cursor..end);
                }
            }
            // Erase Characters (ECH)
            'X' => {
                let end = (self.cursor + count).min(self.line.len());
                for ch in &mut self.line[self.cursor..end] {
                    *ch = ' ';
                }
            }
            // Cursor Horizontal Absolute (CHA)
            'G' => {
                self.cursor = count.saturating_sub(1);
            }
            _ => {}
        }
    }
}

impl Default for TerminalCommandTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl TerminalCommandTracker {
    #[must_use]
    pub fn new() -> Self {
        Self {
            parser: Parser::new(),
            screen: LineScreenState::default(),
            in_escape_seq: false,
            stdin_buf: Vec::new(),
            stdin_cursor: 0,
        }
    }

    /// Feed raw PTY stdout bytes received from the target SSH server.
    pub fn feed_stdout(&mut self, data: &[u8]) {
        self.parser.advance(&mut self.screen, data);
    }

    /// Feed raw stdin bytes typed by the client BEFORE forwarding to the target server.
    ///
    /// If the payload contains a command submission (`\r` or `\n`), returns the resolved
    /// command string (preferring the live PTY echoed line after stripping shell prompts
    /// so Tab-completion and history recall are accurately captured).
    pub fn feed_stdin_and_peek_submit(&mut self, data: &[u8]) -> Option<String> {
        let mut submitted = None;

        for &b in data {
            if self.in_escape_seq {
                // Consume CSI / SS3 arrow escape sequences until final alphabetic/tilde byte.
                if (0x40..=0x7e).contains(&b) && b != b'[' && b != b'O' {
                    self.in_escape_seq = false;
                }
                continue;
            }

            match b {
                // ESC
                0x1b => {
                    self.in_escape_seq = true;
                }
                // Enter (CR or LF) -> resolve current command candidate
                b'\r' | b'\n' => {
                    let candidate = self.resolve_current_command();
                    self.stdin_buf.clear();
                    self.stdin_cursor = 0;
                    if !candidate.is_empty() {
                        submitted = Some(candidate);
                    }
                }
                // Ctrl+C -> abort current line
                0x03 => {
                    self.stdin_buf.clear();
                    self.stdin_cursor = 0;
                }
                // Ctrl+U -> clear entire line
                0x15 => {
                    self.stdin_buf.clear();
                    self.stdin_cursor = 0;
                }
                // Ctrl+W -> delete previous word
                0x17 => {
                    while self.stdin_cursor > 0 && self.stdin_buf[self.stdin_cursor - 1] == ' ' {
                        self.stdin_cursor -= 1;
                        self.stdin_buf.remove(self.stdin_cursor);
                    }
                    while self.stdin_cursor > 0 && self.stdin_buf[self.stdin_cursor - 1] != ' ' {
                        self.stdin_cursor -= 1;
                        self.stdin_buf.remove(self.stdin_cursor);
                    }
                }
                // Backspace / DEL
                0x08 | 0x7f => {
                    if self.stdin_cursor > 0 {
                        self.stdin_cursor -= 1;
                        self.stdin_buf.remove(self.stdin_cursor);
                    }
                }
                // Printable ASCII & UTF-8 bytes
                0x20..=0x7e => {
                    let ch = b as char;
                    self.stdin_buf.insert(self.stdin_cursor, ch);
                    self.stdin_cursor += 1;
                }
                _ => {}
            }
        }

        submitted
    }

    /// Clear tracked state after blocking a command so the next line starts clean.
    pub fn reset_after_block(&mut self) {
        self.stdin_buf.clear();
        self.stdin_cursor = 0;
    }

    fn resolve_current_command(&self) -> String {
        let echoed = strip_shell_prompt(&self.screen.current_text());
        if !echoed.is_empty() {
            return echoed;
        }
        self.stdin_buf.iter().collect::<String>().trim().to_string()
    }
}

/// Strip common interactive shell prompts (e.g., `ops@host:~$ cmd`, `[root@web /]# cmd`, `$ cmd`)
/// while preserving commands that themselves contain `$` or `#` arguments.
fn strip_shell_prompt(line: &str) -> String {
    let leading_trimmed = line.trim_start();
    if leading_trimmed.trim().is_empty() {
        return String::new();
    }

    // Standard prompt delimiters: `$ `, `# `, `% `, `> ` (preserve trailing space so empty prompt matches!)
    for delim in ["$ ", "# ", "% ", "> "] {
        if let Some(pos) = leading_trimmed.find(delim) {
            let prefix = &leading_trimmed[..pos];
            // Heuristic: prompt prefix typically has no spaces or contains `@` / `:` / `]` / `~`
            let looks_like_prompt = prefix.is_empty()
                || prefix.contains('@')
                || prefix.contains(':')
                || prefix.ends_with(']')
                || prefix.ends_with('~')
                || !prefix.contains(' ');
            if looks_like_prompt {
                return leading_trimmed[pos + delim.len()..].trim().to_string();
            }
        }
    }

    // Bare prompt without trailing space (e.g. `host:~$` or `[root@web /]#`)
    let trimmed = leading_trimmed.trim_end();
    if let Some(prefix) = trimmed
        .strip_suffix('$')
        .or_else(|| trimmed.strip_suffix('#'))
        .or_else(|| trimmed.strip_suffix('%'))
    {
        let looks_like_prompt = prefix.is_empty()
            || prefix.contains('@')
            || prefix.contains(':')
            || prefix.ends_with(']')
            || prefix.ends_with('~')
            || !prefix.contains(' ');
        if looks_like_prompt {
            return String::new();
        }
    }

    trimmed.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_command_accurately_across_tab_completion_and_backspaces() {
        let mut tracker = TerminalCommandTracker::new();

        // Target shell renders prompt
        tracker.feed_stdout(b"ops@target:~$ ");

        // User types `rm -r` and target echoes it
        assert!(tracker.feed_stdin_and_peek_submit(b"rm -r").is_none());
        tracker.feed_stdout(b"rm -r");

        // User hits Tab -> target shell auto-completes to `rm -rf /tmp/a`
        assert!(tracker.feed_stdin_and_peek_submit(b"\t").is_none());
        tracker.feed_stdout(b"f /tmp/a");

        // User presses backspace 5 times (`tmp/a`) -> target emits BS + space + BS or BS + CSI K
        assert!(
            tracker
                .feed_stdin_and_peek_submit(&[0x7f, 0x7f, 0x7f, 0x7f, 0x7f])
                .is_none()
        );
        tracker.feed_stdout(b"\x08\x08\x08\x08\x08\x1b[K");

        // User presses Enter -> tracker resolves exact executed command `rm -rf /`
        let cmd = tracker
            .feed_stdin_and_peek_submit(b"\r")
            .expect("Enter must resolve command");
        assert_eq!(cmd, "rm -rf /");
    }

    #[test]
    fn handles_ctrl_u_and_plain_stdin_fallback() {
        let mut tracker = TerminalCommandTracker::new();
        assert!(tracker.feed_stdin_and_peek_submit(b"wrong cmd").is_none());
        assert!(tracker.feed_stdin_and_peek_submit(&[0x15]).is_none());
        let cmd = tracker
            .feed_stdin_and_peek_submit(b"whoami\r")
            .expect("should submit whoami");
        assert_eq!(cmd, "whoami");
    }

    #[test]
    fn handles_single_frame_pasted_command_after_shell_prompt() {
        let mut tracker = TerminalCommandTracker::new();
        tracker.feed_stdout(b"e496cf9bd9d5:~$ ");
        let cmd = tracker
            .feed_stdin_and_peek_submit(b"echo PICKET_WS_OK && whoami\r")
            .expect("pasted command must resolve");
        assert_eq!(cmd, "echo PICKET_WS_OK && whoami");
    }
}
