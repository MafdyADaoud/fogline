//! # fogline-flows
//!
//! Pull request briefings, merge gates and private self-checks, shared by the `fogline` command
//! line and by servers.
//!
//! Nothing here reads environment variables, prints, or reads the clock: callers pass in the
//! platform adapter, LLM service, store, policy and current time.

pub mod briefing;
mod error;
pub mod gate;
mod modules;
pub mod policy;
mod pr;
pub mod selfcheck;
pub mod simulate;

pub use error::FlowError;
pub use modules::{TouchedModules, record_touched_modules, scan_repo_modules};
pub use pr::{diff_text, short_sha};

#[cfg(test)]
mod tests {
    use fogline_core::Policy;
    use fogline_llm::{InMemoryCache, LlmProvider, LlmService};
    use fogline_platforms::{CodePlatform, PullRequestRef};
    use fogline_store::{OrgEncryptionKey, Store};

    use crate::selfcheck::token::LinkSigningKey;

    fn assert_send<T: Send>(_: &T) {}

    /// A server runs each flow in a spawned task, which only compiles while the futures are
    /// `Send`. Never called: compiling it is the test.
    #[allow(dead_code)]
    fn flows_can_run_in_spawned_tasks<P: CodePlatform, S: Store, L: LlmProvider>(
        platform: &P,
        llm: &LlmService<L, InMemoryCache>,
        store: &S,
        policy: &Policy,
        pr: &PullRequestRef,
        keys: &(LinkSigningKey, OrgEncryptionKey),
    ) {
        let options = crate::briefing::BriefingOptions::default();
        assert_send(&crate::briefing::run_pr_briefing(platform, llm, policy, pr, &options, None));
        let options = crate::gate::GateOptions::new(0);
        assert_send(&crate::gate::run_gate_check(platform, store, policy, pr, &options));
        assert_send(&crate::selfcheck::service::submit_self_check_answers(
            store,
            llm,
            policy,
            &keys.0,
            &keys.1,
            "",
            &[],
            0,
            0,
        ));
    }
}
