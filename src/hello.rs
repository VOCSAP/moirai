//! Windows Hello check run after the typed console code. A process of the same
//! Windows user can read the console and type into it, so the code alone does
//! not prove a human is present; the Hello PIN or biometrics prompt is shown
//! by the system and the agent does not know the PIN.

use windows::core::{factory, HSTRING};
use windows::Security::Credentials::UI::{UserConsentVerificationResult, UserConsentVerifier};
use windows::Win32::System::Console::GetConsoleWindow;
use windows::Win32::System::WinRT::{IUserConsentVerifierInterop, RoInitialize, RO_INIT_MULTITHREADED};

use windows_future::IAsyncOperation;

use crate::confirm::{not_confirmed as refused, Action};
use crate::error::{escape, MoiraError};

pub trait Verifier {
    fn verify(&self, message: &str) -> Result<(), MoiraError>;
}

const SETUP: &str = "set up a Windows Hello PIN in Settings > Accounts > Sign-in options, then retry";

/// Maps a Hello result other than `Verified` to the error the operator reads.
pub fn refusal(result: UserConsentVerificationResult) -> MoiraError {
    match result {
        UserConsentVerificationResult::Canceled => refused("Windows Hello verification was canceled"),
        UserConsentVerificationResult::RetriesExhausted => {
            refused("Windows Hello verification failed too many times (RetriesExhausted)")
        }
        UserConsentVerificationResult::DeviceBusy => refused("Windows Hello is busy (DeviceBusy)"),
        UserConsentVerificationResult::DisabledByPolicy => {
            refused("Windows Hello is disabled by policy (DisabledByPolicy)")
        }
        UserConsentVerificationResult::NotConfiguredForUser => {
            refused(&format!("Windows Hello is not configured for this user (NotConfiguredForUser); {SETUP}"))
        }
        UserConsentVerificationResult::DeviceNotPresent => {
            refused(&format!("no Windows Hello device is present (DeviceNotPresent); {SETUP}"))
        }
        other => refused(&format!("Windows Hello returned an unexpected result ({})", other.0)),
    }
}

/// What the Hello prompt tells the operator they are approving.
pub fn message(action: &Action) -> String {
    match &action.target {
        Some(t) => format!("moira {} {}", escape(&action.command), escape(t)),
        None => format!("moira {}", escape(&action.command)),
    }
}

pub struct WindowsHello;

impl WindowsHello {
    fn request(message: &str) -> windows::core::Result<UserConsentVerificationResult> {
        // A thread already in another apartment answers RPC_E_CHANGED_MODE, which is fine.
        // SAFETY: RoInitialize has no preconditions; the thread stays initialized until exit.
        let _ = unsafe { RoInitialize(RO_INIT_MULTITHREADED) };
        let text = HSTRING::from(message);
        // SAFETY: GetConsoleWindow has no preconditions.
        let console = unsafe { GetConsoleWindow() };
        if console.0.is_null() {
            return UserConsentVerifier::RequestVerificationAsync(&text)?.join();
        }
        let interop = factory::<UserConsentVerifier, IUserConsentVerifierInterop>()?;
        // SAFETY: `console` is a live window handle owned by this process.
        unsafe {
            interop.RequestVerificationForWindowAsync::<IAsyncOperation<UserConsentVerificationResult>>(console, &text)?
        }
        .join()
    }
}

/// Only `Verified` confirms; a refused result or a failure to ask does not.
pub fn outcome(asked: windows::core::Result<UserConsentVerificationResult>) -> Result<(), MoiraError> {
    match asked {
        Ok(UserConsentVerificationResult::Verified) => Ok(()),
        Ok(other) => Err(refusal(other)),
        Err(e) => Err(refused(&format!("Windows Hello could not be asked ({e})"))),
    }
}

impl Verifier for WindowsHello {
    fn verify(&self, message: &str) -> Result<(), MoiraError> {
        outcome(Self::request(message))
    }
}

#[cfg(feature = "test-hooks")]
pub mod fake {
    use super::*;

    /// Stands for the Hello prompt: `verified`, or the name of a refused
    /// result (`canceled`, `retries`, `busy`, `policy`, `notconfigured`,
    /// `nodevice`), or `error` for a failure to ask.
    pub struct Fake(pub String);

    impl Verifier for Fake {
        fn verify(&self, _message: &str) -> Result<(), MoiraError> {
            use UserConsentVerificationResult as R;
            match self.0.as_str() {
                "verified" => Ok(()),
                "canceled" => Err(refusal(R::Canceled)),
                "retries" => Err(refusal(R::RetriesExhausted)),
                "busy" => Err(refusal(R::DeviceBusy)),
                "policy" => Err(refusal(R::DisabledByPolicy)),
                "notconfigured" => Err(refusal(R::NotConfiguredForUser)),
                "nodevice" => Err(refusal(R::DeviceNotPresent)),
                _ => Err(refused("Windows Hello could not be asked (fake error)")),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::confirm::{require_then_verify, CodeSource, Console, ReadOutcome};
    use crate::error::Code;
    use std::cell::Cell;
    use std::time::Duration;

    struct Calls(Cell<u32>, Result<(), ()>);
    impl Verifier for Calls {
        fn verify(&self, _: &str) -> Result<(), MoiraError> {
            self.0.set(self.0.get() + 1);
            self.1.map_err(|()| refused("Windows Hello could not be asked (x)"))
        }
    }

    struct Typed(&'static str);
    impl Console for Typed {
        fn write_prompt(&self, _: &str) -> Result<(), MoiraError> {
            Ok(())
        }
        fn read_line(&self, _: Duration) -> ReadOutcome {
            ReadOutcome::Line(self.0.to_string())
        }
    }

    struct Fixed;
    impl CodeSource for Fixed {
        fn next_code(&mut self) -> Result<String, MoiraError> {
            Ok("rust42".into())
        }
    }

    fn action() -> Action {
        Action { command: "grant".into(), target: Some("C:\\x".into()), scope: None, effect: "e".into() }
    }

    fn run(typed: &'static str, v: &Calls) -> Result<(), MoiraError> {
        require_then_verify(&Typed(typed), &action(), &mut Fixed, Duration::from_secs(1), v)
    }

    #[test]
    fn a_verified_hello_after_the_right_code_confirms() {
        let v = Calls(Cell::new(0), Ok(()));
        assert!(run("rust42", &v).is_ok());
        assert_eq!(v.0.get(), 1);
    }

    #[test]
    fn a_refused_hello_is_not_confirmed() {
        for r in [
            UserConsentVerificationResult::Canceled,
            UserConsentVerificationResult::RetriesExhausted,
            UserConsentVerificationResult::DeviceBusy,
            UserConsentVerificationResult::DisabledByPolicy,
            UserConsentVerificationResult::NotConfiguredForUser,
            UserConsentVerificationResult::DeviceNotPresent,
        ] {
            let e = refusal(r);
            assert_eq!(e.code(), Code::NotConfirmed);
            assert!(e.message().ends_with("; nothing was done"), "{}", e.message());
        }
        let setup = refusal(UserConsentVerificationResult::NotConfiguredForUser);
        assert!(setup.message().contains("Windows Hello PIN"), "{}", setup.message());
        assert!(refusal(UserConsentVerificationResult::DeviceNotPresent).message().contains("Windows Hello PIN"));
    }

    #[test]
    fn a_verifier_error_is_not_confirmed() {
        let v = Calls(Cell::new(0), Err(()));
        let e = run("rust42", &v).unwrap_err();
        assert_eq!(e.code(), Code::NotConfirmed);
        assert_eq!(v.0.get(), 1);
    }

    #[test]
    fn a_windows_error_while_asking_is_not_confirmed() {
        let e = outcome(Err(windows::core::Error::from_hresult(windows::core::HRESULT(0x8000_4005_u32 as i32))))
            .unwrap_err();
        assert_eq!(e.code(), Code::NotConfirmed);
        assert!(e.message().starts_with("Windows Hello could not be asked"), "{}", e.message());
        assert!(e.message().ends_with("; nothing was done"), "{}", e.message());
    }

    #[test]
    fn only_a_verified_result_confirms() {
        assert!(outcome(Ok(UserConsentVerificationResult::Verified)).is_ok());
        assert_eq!(outcome(Ok(UserConsentVerificationResult::Canceled)).unwrap_err().code(), Code::NotConfirmed);
    }

    #[cfg(feature = "test-hooks")]
    #[test]
    fn an_unknown_fake_verdict_stands_for_a_failure_to_ask() {
        let e = fake::Fake("garbled".into()).verify("m").unwrap_err();
        assert_eq!(e.code(), Code::NotConfirmed);
    }

    #[test]
    fn a_wrong_code_never_reaches_the_verifier() {
        let v = Calls(Cell::new(0), Ok(()));
        let e = run("nope", &v).unwrap_err();
        assert_eq!(e.code(), Code::NotConfirmed);
        assert_eq!(v.0.get(), 0);
    }

    #[test]
    fn the_message_names_the_command_and_the_target() {
        assert_eq!(message(&action()), "moira grant C:\\x");
    }
}
