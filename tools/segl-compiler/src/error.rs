#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Error {
    pub code: &'static str,
    pub message: String,
    pub path: String,
    pub line: u32,
    pub column: u32,
}

impl Error {
    pub fn new(
        code: &'static str,
        message: impl Into<String>,
        path: impl Into<String>,
        line: u32,
        column: u32,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            path: path.into(),
            line,
            column,
        }
    }

    pub fn display_line(&self) -> String {
        if self.code.is_empty() {
            format!(
                "{}:{}:{}: {}",
                self.path, self.line, self.column, self.message
            )
        } else {
            format!(
                "{}:{}:{}: {}: {}",
                self.path, self.line, self.column, self.code, self.message
            )
        }
    }
}
