use std::io::IsTerminal;

/// Minimal zero-dependency ANSI terminal styling helper.
/// Automatically disables color when stdout is not a TTY or `NO_COLOR` is set.
#[derive(Clone, Copy)]
pub struct Style {
    color: bool,
}

impl Style {
    pub fn stdout() -> Self {
        let color = std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
        Self { color }
    }

    #[cfg(test)]
    pub fn plain() -> Self {
        Self { color: false }
    }

    pub fn green(&self, s: &str) -> String {
        if self.color {
            format!("\x1b[32m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    pub fn red(&self, s: &str) -> String {
        if self.color {
            format!("\x1b[31m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    pub fn red_bold(&self, s: &str) -> String {
        if self.color {
            format!("\x1b[1;31m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    pub fn yellow(&self, s: &str) -> String {
        if self.color {
            format!("\x1b[33m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    pub fn cyan(&self, s: &str) -> String {
        if self.color {
            format!("\x1b[36m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    pub fn bold(&self, s: &str) -> String {
        if self.color {
            format!("\x1b[1m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    pub fn dim(&self, s: &str) -> String {
        if self.color {
            format!("\x1b[2m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    pub fn ok(&self) -> String {
        self.green("[ OK ]")
    }

    pub fn warn(&self) -> String {
        self.yellow("[WARN]")
    }

    pub fn fail(&self) -> String {
        self.red("[FAIL]")
    }

    pub fn opt(&self) -> String {
        self.dim("[ -- ]")
    }

    pub fn section(&self, title: &str) -> String {
        let prefix = format!("── {title} ");
        let char_len = prefix.chars().count();
        let pad = 76usize.saturating_sub(char_len).max(4);
        let rule = "─".repeat(pad);
        format!(
            "{} {}{}",
            self.dim("──"),
            self.bold(title),
            self.dim(&format!(" {rule}"))
        )
    }
}
