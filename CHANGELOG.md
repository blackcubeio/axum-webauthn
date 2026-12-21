# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

## [1.0.0] - 2026-12-22

Initial release.

- `PasskeyCeremonies`: the code of the passkey routes, one method each — the options of an enrolment
  (`enrol_options`), the enrolment (`enrol`), the list (`passkeys`), the removal by owner (`remove`), the options of a
  login (`login_options`), the login (`verify`). Each handler of the application calls one and answers what it wants;
  the bodies are `EnrolmentBody` `{challenge, name, credential}` and `LoginBody` `{challenge, credential}`.
- The trait `PasskeyStore`: the passkeys of the application found, listed by owner, written after an enrolment, their
  counter saved, removed; the application implements it on its own table.
- `Webauthn`: registration and login options in the JSON forms of the browser API (`creation_options`,
  `request_options`), each with the state of `webauthn-rs-core` that verifies its answer; the verification
  (`verify_registration`, which gives the columns to store, AAGUID and COSE key included; `verify_authentication`);
  the key of a stored passkey (`create_credential_record`). ES256 and RS256; user verification required,
  discoverable keys, no attestation, `credProps` asked at enrolment.
- `WebauthnConfig`: relying party identifier and origin, from the configuration or from the `Host` header; timeout
  and challenge lifetime.
- `PasskeyChallenges`: the options draw the challenge, kept with its state for one use, bound to its purpose
  (`ChallengePurpose::Enrol`, `Login`), to its owner (`OwnerId`) and, for an enrolment, to its user handle, under the
  key of `blackcube/webauthn`, in the cache of the application (the trait `ChallengeCache`).
- The trait `Passkey`: what the ceremonies read of a stored passkey, its owner included; the application implements it
  on its own model.
- `passkey_guard`: the login middleware, built on `PasskeyCeremonies::verify`; the application gives its ceremonies and
  how to refuse, its handler receives the verified passkey in the extensions of the request.
- `PasskeyDevicesRefresh`: the AAGUID registry built into the crate, icons written in the given directory, models
  saved by the application (the trait `PasskeyDevices`); `RefreshDevicesCommand`, a clap `Args` for the command line
  `webauthn:refreshDevices <path>` (feature `command`).
- Samples to copy: the tables `passkeys` and `passkeyDevices` (the ones of `blackcube/webauthn`), their sea-orm
  models, the store of the passkeys, the models of a refresh, the cache on Redis.
- Documentation: `docs/` for developers, `llm-doc/` for LLMs, shipped in the crate.
- Tested against the reference ceremonies of `blackcube/webauthn`, captured with Chromium, on a real database and a
  real Redis, no mock.
