use chickinfry::client::ClientError;
use chickinfry_client_required_auth::{Client, client as sdk};
use serde_json::{Value, json};

pub(super) fn call(client: &Client, operation: &str, input: &Value) -> Result<Value, ClientError> {
    let text = |field: &str| input[field].as_str().expect("validated input").to_owned();
    match operation {
        "auth.signup" => {
            let output = client.auth.signup(&sdk::AuthSignupInput {
                email: text("email"),
                password: text("password"),
            })?;
            Ok(json!({"accepted":output.accepted, "attempt":output.attempt}))
        }
        "auth.send_verification_email" => {
            if input.get("attempt").is_some() && input.get("email").is_some() {
                return Err(ClientError::new("invalid_argument", None, false));
            }
            let target = if input.get("attempt").is_some() {
                Some(sdk::AuthSendVerificationEmailInputTargetChoice::Attempt(
                    text("attempt"),
                ))
            } else {
                input
                    .get("email")
                    .map(|_| sdk::AuthSendVerificationEmailInputTargetChoice::Email(text("email")))
            };
            let output = client
                .auth
                .send_verification_email(&sdk::AuthSendVerificationEmailInput { target })?;
            Ok(json!({"accepted":output.accepted}))
        }
        "auth.verify_email" => {
            if input.get("attempt").is_some() && input.get("email").is_some() {
                return Err(ClientError::new("invalid_argument", None, false));
            }
            let target = if input.get("attempt").is_some() {
                Some(sdk::AuthVerifyEmailInputTargetChoice::Attempt(text(
                    "attempt",
                )))
            } else {
                input
                    .get("email")
                    .map(|_| sdk::AuthVerifyEmailInputTargetChoice::Email(text("email")))
            };
            let output = client.auth.verify_email(&sdk::AuthVerifyEmailInput {
                target,
                code: text("code"),
            })?;
            Ok(
                json!({"access_token":output.access_token, "refresh_token":output.refresh_token,
                "expires_at":output.expires_at, "refresh_expires_at":output.refresh_expires_at,
                "user_id":output.user_id, "session_id":output.session_id, "email_verified":output.email_verified}),
            )
        }
        "auth.logout" => {
            let output = client.auth.logout(&sdk::AuthLogoutInput {})?;
            Ok(json!({"status": output.status}))
        }
        "auth.signin" => {
            let output = client.auth.signin(&sdk::AuthSigninInput {
                email: text("email"),
                password: text("password"),
            })?;
            Ok(
                json!({"access_token":output.access_token, "refresh_token":output.refresh_token,
                "expires_at":output.expires_at, "refresh_expires_at":output.refresh_expires_at,
                "user_id":output.user_id, "session_id":output.session_id, "email_verified":output.email_verified}),
            )
        }
        _ => Err(ClientError::new("unimplemented", None, false)),
    }
}
