use std::fmt;

/// Sanitized solver failure.
///
/// Captcha endpoints echo request state (session tokens, redirect URLs and
/// account identifiers) in their bodies, so errors here never carry a response
/// body or a URL. Callers log the variant and may retry a fresh challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The challenge JSON is missing the fields this solver can use.
    Challenge,
    /// A captcha-service HTTPS request failed or returned non-JSON.
    Network,
    /// The captcha page layout was not recognized.
    Page,
    /// The slider image could not be decoded or described an invalid grid.
    Puzzle,
    /// The service rejected the submitted answer.
    Rejected,
    /// The service answered `error_limit`: the session must not be retried.
    RateLimited,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Challenge => "captcha: unsupported challenge data",
            Self::Network => "captcha: service request failed",
            Self::Page => "captcha: page layout not recognized",
            Self::Puzzle => "captcha: puzzle payload is invalid",
            Self::Rejected => "captcha: answer rejected",
            Self::RateLimited => "captcha: session rate limit reached",
        })
    }
}

impl std::error::Error for Error {}
