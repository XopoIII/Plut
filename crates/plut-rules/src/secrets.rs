//! Credential-shaped literals. Only published key formats are matched, so the rules stay
//! quiet on ordinary strings; nothing here guesses at entropy.

/// Prefixes used by providers that publish their key format.
const PREFIXES: &[&str] = &[
    "rbx-",
    "sk-",
    "sk_live_",
    "rk_live_",
    "whsec_",
    "ghp_",
    "gho_",
    "github_pat_",
    "glpat-",
    "npm_",
    "sbp_",
    "xoxb-",
    "xoxp-",
    "AKIA",
    "AIza",
    "_|WARNING:-DO-NOT-SHARE-THIS.",
    "-----BEGIN PRIVATE KEY-----",
    "-----BEGIN RSA PRIVATE KEY-----",
    "-----BEGIN EC PRIVATE KEY-----",
    "-----BEGIN OPENSSH PRIVATE KEY-----",
];

/// Query parameters that carry a credential.
const PARAMETERS: &[&str] = &["api_key=", "apikey=", "access_token=", "secret="];

/// Webhook and bot endpoints whose URL itself acts as a bearer credential.
const WEBHOOK_URLS: &[&str] = &[
    "discord.com/api/webhooks/",
    "discordapp.com/api/webhooks/",
    "webhook.lewisakura.moe/api/webhooks/",
    "hooks.hyra.io/api/webhooks/",
    "api.telegram.org/bot",
];

/// Literals shorter than this are too short to be a key.
const MIN_LENGTH: usize = 12;

/// Whether a string literal looks like a credential.
#[must_use]
pub fn looks_like_secret(text: &str) -> bool {
    if text.len() < MIN_LENGTH {
        return false;
    }

    PREFIXES.iter().any(|prefix| text.starts_with(prefix))
        || PARAMETERS.iter().any(|parameter| text.contains(parameter))
        || looks_like_webhook_url(text)
}

/// Whether a string literal is a webhook or bot URL that embeds its secret token.
#[must_use]
pub fn looks_like_webhook_url(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    WEBHOOK_URLS.iter().any(|marker| {
        lower
            .find(marker)
            .is_some_and(|position| lower.len() >= position + marker.len() + 8)
    })
}

#[cfg(test)]
mod tests {
    use super::{looks_like_secret, looks_like_webhook_url};

    #[test]
    fn matches_a_provider_key() {
        assert!(looks_like_secret("sk_live_51H8xQ2eZvKYlo2C"));
        assert!(looks_like_secret("glpat-abc123def4567890"));
        assert!(looks_like_secret("whsec_abcdef0123456789"));
    }

    #[test]
    fn matches_a_roblosecurity_cookie() {
        assert!(looks_like_secret(
            "_|WARNING:-DO-NOT-SHARE-THIS.--Sharing-this-will-allow-someone-to-log-in|_ABC"
        ));
    }

    #[test]
    fn matches_a_discord_or_telegram_webhook() {
        assert!(looks_like_webhook_url(
            "https://discord.com/api/webhooks/123456789012345678/abcdef1234567890"
        ));
        assert!(looks_like_secret(
            "https://discord.com/api/webhooks/123456789012345678/abcdef1234567890"
        ));
        assert!(looks_like_secret(
            "https://api.telegram.org/bot123456:ABC-DEF1234/sendMessage"
        ));
    }

    #[test]
    fn ignores_a_webhook_prefix_without_a_token() {
        assert!(!looks_like_webhook_url("https://discord.com/api/webhooks/"));
    }

    #[test]
    fn matches_a_key_in_a_query() {
        assert!(looks_like_secret(
            "https://api.example.com/v1?api_key=abcdef123456"
        ));
    }

    #[test]
    fn ignores_an_ordinary_url() {
        assert!(!looks_like_secret("https://api.example.com/v1"));
    }

    #[test]
    fn ignores_a_short_string() {
        assert!(!looks_like_secret("sk-short"));
    }
}
