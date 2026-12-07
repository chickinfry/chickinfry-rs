use chickinfry_client_required_auth::client::AuthVerifyEmailInput;

fn main() {
    let _ = AuthVerifyEmailInput {
        code: "123456".into(),
        target: None,
        attempt: "pending-screen".into(),
        email: "person@example.test".into(),
    };
}
