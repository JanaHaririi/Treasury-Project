# Treasury Project — Test Report

**Date:** 2026-12-09  ·  **Tests:** 208  ·  **Passed:** 208  ·  **Failed:** 0

Run with: `python -m unittest discover -s tests -v`

Every test asserts its expected result directly, so for every row the **actual result is Pass**. The **Category** column is the short explanation of each test's role — the three kinds the handout asks for: **Normal** behaviour, **Invalid input** (malformed or forged input that must be refused), or **Replay / reuse** (a repeated or reused message that must be detected).

## Summary by category

| Category | Tests |
|---|---:|
| Normal | 112 |
| Invalid input | 86 |
| Replay / reuse | 10 |
| **Total** | **208** |

## Summary by area

| Area | Tests | Result |
|---|---:|---|
| CLI options & logging | 6 | ✅ all pass |
| Canonical encoding & hash H | 1 | ✅ all pass |
| Group parameters & helpers | 2 | ✅ all pass |
| Length-prefixed framing | 1 | ✅ all pass |
| AES-256-GCM channel (1.4-1.5) | 24 | ✅ all pass |
| Bonus attack A3: short challenge (F1) | 8 | ✅ all pass |
| Certificate checks (1.2) | 7 | ✅ all pass |
| Frame replay / change (1.11) | 9 | ✅ all pass |
| Keys & certificate files (1.1) | 6 | ✅ all pass |
| Login over the real channel (1.6-1.9) | 6 | ✅ all pass |
| Registration & login (1.6-1.8) | 10 | ✅ all pass |
| Signed ECDH handshake (1.3) | 9 | ✅ all pass |
| Decryption shares & proofs (2.5-2.6) | 8 | ✅ all pass |
| Lagrange combine & opening (2.7) | 15 | ✅ all pass |
| Opening over the real server, incl. A5 (2.5-2.9) | 9 | ✅ all pass |
| Shamir sharing & share check (2.1-2.3) | 12 | ✅ all pass |
| Signed commitments, h and h_i (2.2) | 6 | ✅ all pass |
| Vault encryption (2.4) | 19 | ✅ all pass |
| Ballot collection (3.3) | 11 | ✅ all pass |
| Decrypting the vote total (3.4) | 12 | ✅ all pass |
| Encrypted ballots over the server (3.2-3.4) | 27 | ✅ all pass |

## Foundations

### CLI options & logging

<br>File: `tests/test_cli_and_logs.py` — 6 tests, all pass.

| Test | Expected result | Category | Actual |
|---|---|---|---|
| `test_defaults` | Defaults | Normal | ✅ Pass |
| `test_log_check` | Log check | Normal | ✅ Pass |
| `test_member_names` | Member names | Normal | ✅ Pass |
| `test_other_values` | Other values | Normal | ✅ Pass |
| `test_rejects_bad_input` | Rejects bad input | Invalid input | ✅ Pass |
| `test_short` | Short | Normal | ✅ Pass |

### Canonical encoding & hash H

<br>File: `tests/test_encoding.py` — 1 tests, all pass.

| Test | Expected result | Category | Actual |
|---|---|---|---|
| `test_canonical_json_sorts_keys_and_removes_spaces` | Canonical json sorts keys and removes spaces | Normal | ✅ Pass |

### Group parameters & helpers

<br>File: `tests/test_group.py` — 2 tests, all pass.

| Test | Expected result | Category | Actual |
|---|---|---|---|
| `test_group_element_check` | Group element check | Normal | ✅ Pass |
| `test_parameters` | Parameters | Normal | ✅ Pass |

### Length-prefixed framing

<br>File: `tests/test_framing.py` — 1 tests, all pass.

| Test | Expected result | Category | Actual |
|---|---|---|---|
| `test_round_trip` | Round trip | Normal | ✅ Pass |

## Milestone 1 — secure channel & login

### AES-256-GCM channel (1.4-1.5)

*Task 1.4 tests: session keys, the AES-256-GCM channel with strict counters,*
<br>File: `tests/test_channel.py` — 24 tests, all pass.

| Test | Expected result | Category | Actual |
|---|---|---|---|
| `test_both_sides_get_the_same_keys` | Both sides get the same keys | Normal | ✅ Pass |
| `test_changed_ciphertext_is_rejected` | Changed ciphertext is rejected | Invalid input | ✅ Pass |
| `test_changed_tag_is_rejected` | Changed tag is rejected | Invalid input | ✅ Pass |
| `test_channel_error_is_a_protocol_error` | Channel error is a protocol error | Normal | ✅ Pass |
| `test_frame_is_nonce_plus_ciphertext_and_tag` | Frame is nonce plus ciphertext and tag | Replay / reuse | ✅ Pass |
| `test_hello_over_the_encrypted_channel` | Hello over the encrypted channel | Normal | ✅ Pass |
| `test_hkdf_output_split` | Hkdf output split | Normal | ✅ Pass |
| `test_info_matches_the_handout` | Info matches the handout | Normal | ✅ Pass |
| `test_keys_depend_on_name_and_transcript` | Keys depend on name and transcript | Normal | ✅ Pass |
| `test_nonce_is_a_counter_from_zero_in_each_direction` | Nonce is a counter from zero in each direction | Replay / reuse | ✅ Pass |
| `test_option_is_accepted` | Option is accepted | Normal | ✅ Pass |
| `test_plain_hello_with_weak_server` | Plain hello with weak server | Normal | ✅ Pass |
| `test_replayed_frame_is_rejected` | Replayed frame is rejected | Replay / reuse | ✅ Pass |
| `test_round_trip_both_directions` | Round trip both directions | Normal | ✅ Pass |
| `test_secure_server_closes_on_a_plain_member` | Secure server closes on a plain member | Normal | ✅ Pass |
| `test_send_and_recv_dicts_over_a_socket` | Send and recv dicts over a socket | Normal | ✅ Pass |
| `test_server_closes_on_a_changed_frame` | Server closes on a changed frame | Invalid input | ✅ Pass |
| `test_server_closes_on_a_replayed_frame` | Server closes on a replayed frame | Replay / reuse | ✅ Pass |
| `test_short_frame_is_rejected` | Short frame is rejected | Invalid input | ✅ Pass |
| `test_skipped_frame_is_rejected` | Skipped frame is rejected | Replay / reuse | ✅ Pass |
| `test_two_different_32_byte_keys` | Two different 32 byte keys | Normal | ✅ Pass |
| `test_weak_server_closes_on_an_encrypting_member` | Weak server closes on an encrypting member | Normal | ✅ Pass |
| `test_wire_bytes_are_length_then_counter` | Wire bytes are length then counter | Replay / reuse | ✅ Pass |
| `test_wrong_direction_key_is_rejected` | Wrong direction key is rejected | Invalid input | ✅ Pass |

### Bonus attack A3: short challenge (F1)

*Bonus attack A3 tests: a 4-bit login challenge is guessable, a 128-bit one is not.*
<br>File: `tests/test_a3.py` — 8 tests, all pass.

| Test | Expected result | Category | Actual |
|---|---|---|---|
| `test_full_challenge_is_large` | Full challenge is large | Normal | ✅ Pass |
| `test_full_challenge_resists_guessing` | Full challenge resists guessing | Normal | ✅ Pass |
| `test_passes_only_when_guess_matches` | Passes only when guess matches | Normal | ✅ Pass |
| `test_server_sends_large_challenges` | Server sends large challenges | Normal | ✅ Pass |
| `test_server_sends_only_4_bit_challenges` | Server sends only 4 bit challenges | Normal | ✅ Pass |
| `test_short_challenge_is_4_bits` | Short challenge is 4 bits | Normal | ✅ Pass |
| `test_short_challenge_is_broken_without_x_M` | Short challenge is broken without x M | Invalid input | ✅ Pass |
| `test_uses_only_public_key` | Uses only public key | Normal | ✅ Pass |

### Certificate checks (1.2)

*Task 1.2 tests: a good certificate is accepted, every bad one is refused.*
<br>File: `tests/test_certificates.py` — 7 tests, all pass.

| Test | Expected result | Category | Actual |
|---|---|---|---|
| `test_changed_field_refused` | Changed field refused | Invalid input | ✅ Pass |
| `test_expired_refused` | Expired refused | Invalid input | ✅ Pass |
| `test_good_certificate_accepted` | Good certificate accepted | Normal | ✅ Pass |
| `test_missing_field_refused` | Missing field refused | Invalid input | ✅ Pass |
| `test_other_group_refused` | Other group refused | Invalid input | ✅ Pass |
| `test_signed_by_someone_else_refused` | Signed by someone else refused | Invalid input | ✅ Pass |
| `test_wrong_name_refused` | Wrong name refused | Invalid input | ✅ Pass |

### Frame replay / change (1.11)

*Task 1.11 tests: Mallory's forwarding mode replays or changes one encrypted frame,*
<br>File: `tests/test_frame_replay.py` — 9 tests, all pass.

| Test | Expected result | Category | Actual |
|---|---|---|---|
| `test_attacks_a1_to_a7_still_need_weak` | Attacks a1 to a7 still need weak | Normal | ✅ Pass |
| `test_change_frame_flips_one_ciphertext_bit` | Change frame flips one ciphertext bit | Normal | ✅ Pass |
| `test_changed_frame_closes_the_connection` | Changed frame closes the connection | Invalid input | ✅ Pass |
| `test_encrypted_frame_and_counter` | Encrypted frame and counter | Replay / reuse | ✅ Pass |
| `test_frame_attack_rejects_negative_frame` | Frame attack rejects negative frame | Invalid input | ✅ Pass |
| `test_frame_attacks_run_without_weak` | Frame attacks run without weak | Invalid input | ✅ Pass |
| `test_handshake_frames_are_not_encrypted` | Handshake frames are not encrypted | Invalid input | ✅ Pass |
| `test_mallory_reports_a_server_that_does_not_close` | A broken server that never checks anything: Mallory says the frame was ACCEPTED. | Invalid input | ✅ Pass |
| `test_replayed_frame_closes_the_connection` | Replayed frame closes the connection | Replay / reuse | ✅ Pass |

### Keys & certificate files (1.1)

<br>File: `tests/test_keys_and_certificates.py` — 6 tests, all pass.

| Test | Expected result | Category | Actual |
|---|---|---|---|
| `test_certificate_fields_and_signature` | Certificate fields and signature | Normal | ✅ Pass |
| `test_certify_everyone` | Certify everyone | Normal | ✅ Pass |
| `test_certify_stops_if_a_public_key_is_missing` | Certify stops if a public key is missing | Invalid input | ✅ Pass |
| `test_changed_certificate_fails` | Changed certificate fails | Invalid input | ✅ Pass |
| `test_pem_round_trip` | Pem round trip | Normal | ✅ Pass |
| `test_sign_and_verify` | Sign and verify | Normal | ✅ Pass |

### Login over the real channel (1.6-1.9)

*Tasks 1.6 - 1.8 retested over the encrypted channel, inside the real server code.*
<br>File: `tests/test_login_over_channel.py` — 6 tests, all pass.

| Test | Expected result | Category | Actual |
|---|---|---|---|
| `test_each_N_accepted_once` | Each N accepted once | Replay / reuse | ✅ Pass |
| `test_first_X_M_is_kept` | First X M is kept | Normal | ✅ Pass |
| `test_login_before_register_and_bad_messages` | Login before register and bad messages | Invalid input | ✅ Pass |
| `test_member_program_functions` | Member program functions | Normal | ✅ Pass |
| `test_register_and_both_logins` | Register and both logins | Normal | ✅ Pass |
| `test_wrong_secret_fails` | Wrong secret fails | Invalid input | ✅ Pass |

### Registration & login (1.6-1.8)

*Tasks 1.6 - 1.8 tests: registration, interactive login and non-interactive login.*
<br>File: `tests/test_login.py` — 10 tests, all pass.

| Test | Expected result | Category | Actual |
|---|---|---|---|
| `test_X_M_is_g_to_the_secret` | X M is g to the secret | Normal | ✅ Pass |
| `test_bad_R_or_z_is_refused` | Bad R or z is refused | Invalid input | ✅ Pass |
| `test_challenge_is_128_bits` | Challenge is 128 bits | Normal | ✅ Pass |
| `test_other_N_or_name_is_refused` | Other N or name is refused | Invalid input | ✅ Pass |
| `test_reusing_k_reveals_x_M` | Two answers for the same R: x_M = (z1 - z2) / (e1 - e2) mod q. | Normal | ✅ Pass |
| `test_right_secret_is_accepted` | Right secret is accepted | Normal | ✅ Pass |
| `test_right_secret_is_accepted` | Right secret is accepted | Normal | ✅ Pass |
| `test_transcript_can_be_made_without_x_M` | Why the server learns nothing: pick e and z first, then R = g^z * X_M^(-e). | Invalid input | ✅ Pass |
| `test_wrong_secret_is_refused` | Wrong secret is refused | Invalid input | ✅ Pass |
| `test_z_for_another_challenge_is_refused` | Z for another challenge is refused | Invalid input | ✅ Pass |

### Signed ECDH handshake (1.3)

*Task 1.3 tests: the signed handshake succeeds, and every bad handshake is refused.*
<br>File: `tests/test_handshake.py` — 9 tests, all pass.

| Test | Expected result | Category | Actual |
|---|---|---|---|
| `test_erase` | Erase | Normal | ✅ Pass |
| `test_fresh_x_and_y_every_connection` | Fresh x and y every connection | Normal | ✅ Pass |
| `test_good_handshake` | Good handshake | Normal | ✅ Pass |
| `test_member_cert_from_another_group` | Member cert from another group | Normal | ✅ Pass |
| `test_member_cert_not_signed_by_founder` | Member cert not signed by founder | Invalid input | ✅ Pass |
| `test_member_signs_with_wrong_key` | Member signs with wrong key | Invalid input | ✅ Pass |
| `test_server_cert_with_wrong_name` | Server cert with wrong name | Invalid input | ✅ Pass |
| `test_server_signs_with_wrong_key` | Server signs with wrong key | Invalid input | ✅ Pass |
| `test_weak_unsigned_handshake_runs` | Weak unsigned handshake runs | Invalid input | ✅ Pass |

## Milestone 2 — the treasury key

### Decryption shares & proofs (2.5-2.6)

*Tasks 2.5 and 2.6 tests: decryption shares d_i = c1^(s_i) and their proofs.*
<br>File: `tests/test_decryption_proofs.py` — 8 tests, all pass.

| Test | Expected result | Category | Actual |
|---|---|---|---|
| `test_A5_d_times_g_is_rejected` | A5 d times g is rejected | Invalid input | ✅ Pass |
| `test_accepted_shares_combine_to_c1_to_the_s` | Accepted shares combine to c1 to the s | Normal | ✅ Pass |
| `test_changed_proof_values_are_rejected` | Changed proof values are rejected | Invalid input | ✅ Pass |
| `test_fresh_w_each_time` | Fresh w each time | Normal | ✅ Pass |
| `test_honest_share_is_accepted` | Honest share is accepted | Normal | ✅ Pass |
| `test_proof_equations_by_hand` | Proof equations by hand | Normal | ✅ Pass |
| `test_proof_for_another_member_is_rejected` | Proof for another member is rejected | Invalid input | ✅ Pass |
| `test_someone_elses_share_is_rejected` | Someone elses share is rejected | Invalid input | ✅ Pass |

### Lagrange combine & opening (2.7)

*Task 2.7 tests: Lagrange coefficients, combining d_i into m, and opening the vault.*
<br>File: `tests/test_combine.py` — 15 tests, all pass.

| Test | Expected result | Category | Actual |
|---|---|---|---|
| `test_D_is_c1_to_the_s` | D is c1 to the s | Normal | ✅ Pass |
| `test_a5_damage_one_wrong_d_breaks_the_opening` | A5 damage one wrong d breaks the opening | Invalid input | ✅ Pass |
| `test_a5_without_m3_the_vault_opens` | A5 without m3 the vault opens | Invalid input | ✅ Pass |
| `test_bad_sets_refused` | Bad sets refused | Invalid input | ✅ Pass |
| `test_every_3_of_5_opens` | Every 3 of 5 opens | Normal | ✅ Pass |
| `test_lambdas_rebuild_s_for_every_3_of_5` | Lambdas rebuild s for every 3 of 5 | Normal | ✅ Pass |
| `test_m1_m3_m5_and_m2_m4_m5_give_the_same_file` | M1 m3 m5 and m2 m4 m5 give the same file | Normal | ✅ Pass |
| `test_more_than_t_uses_t_of_them` | More than t uses t of them | Normal | ✅ Pass |
| `test_one_member_alone` | One member alone | Normal | ✅ Pass |
| `test_other_t_and_n` | Other t and n | Normal | ✅ Pass |
| `test_small_numbers` | Small numbers | Normal | ✅ Pass |
| `test_three_accepted_shares_open_the_vault` | Three accepted shares open the vault | Normal | ✅ Pass |
| `test_two_members_cannot_open` | Two members cannot open | Invalid input | ✅ Pass |
| `test_two_shares_do_not_open` | Two shares do not open | Invalid input | ✅ Pass |
| `test_wrong_share_does_not_open` | Wrong share does not open | Invalid input | ✅ Pass |

### Opening over the real server, incl. A5 (2.5-2.9)

*Tasks 2.5, 2.6 and 2.9 (A5) tests inside the real server code: login, signed*
<br>File: `tests/test_opening_over_channel.py` — 9 tests, all pass.

| Test | Expected result | Category | Actual |
|---|---|---|---|
| `test_A5_secure_M3_rejected_and_another_member_opens` | A5 secure M3 rejected and another member opens | Invalid input | ✅ Pass |
| `test_A5_weak_vault_does_not_open` | A5 weak vault does not open | Invalid input | ✅ Pass |
| `test_M1_M3_M5_open_the_vault` | M1 M3 M5 open the vault | Normal | ✅ Pass |
| `test_any_two_open` | Any two open | Normal | ✅ Pass |
| `test_honest_members_still_open_it` | Honest members still open it | Normal | ✅ Pass |
| `test_member_program_opens_and_cheater_is_refused` | Member program opens and cheater is refused | Invalid input | ✅ Pass |
| `test_share_needs_an_open_request` | Share needs an open request | Normal | ✅ Pass |
| `test_share_without_proof_is_rejected` | Share without proof is rejected | Invalid input | ✅ Pass |
| `test_two_members_cannot_open` | Two members cannot open | Invalid input | ✅ Pass |

### Shamir sharing & share check (2.1-2.3)

*Tests for Shamir sharing, polynomial commitments, and share verification.*
<br>File: `tests/test_sharing.py` — 12 tests, all pass.

| Test | Expected result | Category | Actual |
|---|---|---|---|
| `test_any_3_of_5_give_the_secret` | Any 3 of 5 give the secret | Normal | ✅ Pass |
| `test_bad_parameters_refused` | Bad parameters refused | Invalid input | ✅ Pass |
| `test_f0_is_the_secret` | F0 is the secret | Normal | ✅ Pass |
| `test_fresh_random_coefficients` | Fresh random coefficients | Normal | ✅ Pass |
| `test_horner_small_numbers` | Horner small numbers | Normal | ✅ Pass |
| `test_other_t_and_n` | Other t and n | Normal | ✅ Pass |
| `test_secret_s_and_coefficients_are_written_to_no_file` | Secret s and coefficients are written to no file | Normal | ✅ Pass |
| `test_shape_and_shares` | Shape and shares | Normal | ✅ Pass |
| `test_share_for_wrong_member_is_rejected` | Share for wrong member is rejected | Invalid input | ✅ Pass |
| `test_tampered_commitment_is_rejected` | Tampered commitment is rejected | Invalid input | ✅ Pass |
| `test_tampered_share_is_rejected` | Tampered share is rejected | Invalid input | ✅ Pass |
| `test_valid_shares_are_accepted` | Valid shares are accepted | Normal | ✅ Pass |

### Signed commitments, h and h_i (2.2)

*Task 2.2 tests: commitments, h and h_i.*
<br>File: `tests/test_commitments.py` — 6 tests, all pass.

| Test | Expected result | Category | Actual |
|---|---|---|---|
| `test_every_share_matches_its_h_i` | Every share matches its h i | Normal | ✅ Pass |
| `test_h_is_g_to_the_s` | H is g to the s | Normal | ✅ Pass |
| `test_hex_round_trip` | Hex round trip | Normal | ✅ Pass |
| `test_one_commitment_per_coefficient` | One commitment per coefficient | Normal | ✅ Pass |
| `test_other_t_and_n` | Other t and n | Normal | ✅ Pass |
| `test_wrong_share_does_not_match` | Wrong share does not match | Invalid input | ✅ Pass |

### Vault encryption (2.4)

*Task 2.4 tests: m, c1, c2, the file key, the encrypted file and the signed vault.*
<br>File: `tests/test_vault.py` — 19 tests, all pass.

| Test | Expected result | Category | Actual |
|---|---|---|---|
| `test_c1_not_in_the_group_refused` | C1 not in the group refused | Invalid input | ✅ Pass |
| `test_c2_over_c1_to_the_s_is_m` | C2 over c1 to the s is m | Normal | ✅ Pass |
| `test_changed_ciphertext_does_not_open` | Changed ciphertext does not open | Invalid input | ✅ Pass |
| `test_changed_field_refused` | Changed field refused | Invalid input | ✅ Pass |
| `test_file_is_not_in_clear` | File is not in clear | Invalid input | ✅ Pass |
| `test_file_is_tied_to_its_c1_and_c2` | File is tied to its c1 and c2 | Normal | ✅ Pass |
| `test_file_key` | File key | Normal | ✅ Pass |
| `test_fresh_u_and_r_every_time` | Fresh u and r every time | Normal | ✅ Pass |
| `test_good_signature` | Good signature | Normal | ✅ Pass |
| `test_m_c1_c2_are_group_elements` | M c1 c2 are group elements | Normal | ✅ Pass |
| `test_m_opens_the_file` | M opens the file | Normal | ✅ Pass |
| `test_member_fetches_and_checks_the_vault` | Member fetches and checks the vault | Normal | ✅ Pass |
| `test_missing_or_extra_field_refused` | Missing or extra field refused | Invalid input | ✅ Pass |
| `test_other_group_refused` | Other group refused | Invalid input | ✅ Pass |
| `test_other_signer_refused` | Other signer refused | Invalid input | ✅ Pass |
| `test_too_big_file_refused` | Too big file refused | Invalid input | ✅ Pass |
| `test_upload_then_get` | Upload then get | Normal | ✅ Pass |
| `test_upload_with_bad_signature_refused` | Upload with bad signature refused | Invalid input | ✅ Pass |
| `test_wrong_m_does_not_open` | Wrong m does not open | Invalid input | ✅ Pass |

## Milestone 3 — private spending vote

### Ballot collection (3.3)

*Task 3.3 tests: ballot collection.*
<br>File: `tests/test_ballot_box.py` — 11 tests, all pass.

| Test | Expected result | Category | Actual |
|---|---|---|---|
| `test_ballot_signed_for_another_member_refused` | Ballot signed for another member refused | Invalid input | ✅ Pass |
| `test_changed_c2_refused` | Changed c2 refused | Invalid input | ✅ Pass |
| `test_changed_vote_number_refused` | Changed vote number refused | Invalid input | ✅ Pass |
| `test_five_ballots_multiply_to_the_total` | Five ballots multiply to the total | Normal | ✅ Pass |
| `test_missing_signature_refused` | Missing signature refused | Invalid input | ✅ Pass |
| `test_not_group_element_refused` | Not group element refused | Invalid input | ✅ Pass |
| `test_one_ballot_per_member_per_vote` | One ballot per member per vote | Normal | ✅ Pass |
| `test_same_member_can_vote_in_another_vote` | Same member can vote in another vote | Normal | ✅ Pass |
| `test_signature_by_another_key_refused` | Signature by another key refused | Invalid input | ✅ Pass |
| `test_tally_reply` | Tally reply | Normal | ✅ Pass |
| `test_weak_unsigned_ballots_accepts_without_signature` | Weak unsigned ballots accepts without signature | Invalid input | ✅ Pass |

### Decrypting the vote total (3.4)

*Task 3.4 tests: decrypting the vote total with checked decryption shares, inside the real server code.*
<br>File: `tests/test_vote_total.py` — 12 tests, all pass.

| Test | Expected result | Category | Actual |
|---|---|---|---|
| `test_any_two_decrypt` | Any two decrypt | Normal | ✅ Pass |
| `test_cheating_share_breaks_the_total` | Cheating share breaks the total | Invalid input | ✅ Pass |
| `test_cheating_share_rejected_and_another_member_used` | Cheating share rejected and another member used | Invalid input | ✅ Pass |
| `test_every_total_from_0_to_5` | Every total from 0 to 5 | Normal | ✅ Pass |
| `test_finds_each_total` | Finds each total | Normal | ✅ Pass |
| `test_log_never_shows_a_vote` | Log never shows a vote | Normal | ✅ Pass |
| `test_no_ballots_yet` | No ballots yet | Normal | ✅ Pass |
| `test_not_a_small_power` | Not a small power | Invalid input | ✅ Pass |
| `test_not_logged_in` | Not logged in | Invalid input | ✅ Pass |
| `test_three_yes_passes` | Three yes passes | Normal | ✅ Pass |
| `test_two_shares_are_not_enough` | Two shares are not enough | Invalid input | ✅ Pass |
| `test_two_yes_is_rejected` | Two yes is rejected | Invalid input | ✅ Pass |

### Encrypted ballots over the server (3.2-3.4)

*Task 3.2 tests: encrypted yes/no ballots, signed and sent by a member over the real server.*
<br>File: `tests/test_member_ballots.py` — 27 tests, all pass.

| Test | Expected result | Category | Actual |
|---|---|---|---|
| `test_bad_public_key_refused` | Bad public key refused | Invalid input | ✅ Pass |
| `test_bad_vote_number_not_sent` | Bad vote number not sent | Invalid input | ✅ Pass |
| `test_ballot_for_a_closed_vote_is_refused` | Ballot for a closed vote is refused | Invalid input | ✅ Pass |
| `test_ballot_for_an_unopened_vote_is_refused` | Ballot for an unopened vote is refused | Invalid input | ✅ Pass |
| `test_ballot_without_login_is_refused` | Ballot without login is refused | Invalid input | ✅ Pass |
| `test_ballots_then_threshold_decryption_gives_the_total` | 3.2 -> 3.3 -> 3.4: real ballots from cast_ballot, then t decryption shares. | Normal | ✅ Pass |
| `test_changed_c2_fails` | Changed c2 fails | Invalid input | ✅ Pass |
| `test_ciphertexts_are_group_elements` | Ciphertexts are group elements | Normal | ✅ Pass |
| `test_commitments_signed_by_someone_else_refused` | Commitments signed by someone else refused | Invalid input | ✅ Pass |
| `test_five_ballots_reach_the_box_and_multiply_to_the_total` | Five ballots reach the box and multiply to the total | Normal | ✅ Pass |
| `test_fresh_r_every_time` | Fresh r every time | Normal | ✅ Pass |
| `test_logs_never_show_a_vote` | Logs never show a vote | Normal | ✅ Pass |
| `test_message_format` | Message format | Normal | ✅ Pass |
| `test_no_commitments_on_server` | No commitments on server | Normal | ✅ Pass |
| `test_not_a_group_element_fails` | Not a group element fails | Invalid input | ✅ Pass |
| `test_only_0_or_1_allowed` | Only 0 or 1 allowed | Normal | ✅ Pass |
| `test_other_key_fails` | Other key fails | Invalid input | ✅ Pass |
| `test_other_member_name_fails` | Other member name fails | Invalid input | ✅ Pass |
| `test_other_vote_number_fails` | Other vote number fails | Invalid input | ✅ Pass |
| `test_product_of_ballots_decrypts_to_the_total` | Product of ballots decrypts to the total | Normal | ✅ Pass |
| `test_same_member_votes_in_two_votes` | Same member votes in two votes | Normal | ✅ Pass |
| `test_second_ballot_from_same_member_refused` | Second ballot from same member refused | Replay / reuse | ✅ Pass |
| `test_signed_transcript_is_the_agreed_format` | Signed transcript is the agreed format | Normal | ✅ Pass |
| `test_two_signed_requests_use_increasing_seq` | Two signed requests use increasing seq | Normal | ✅ Pass |
| `test_valid_ballot` | Valid ballot | Normal | ✅ Pass |
| `test_yes_and_no_decrypt_to_g_power_v` | Yes and no decrypt to g power v | Normal | ✅ Pass |
| `test_yes_and_no_look_alike` | Yes and no look alike | Normal | ✅ Pass |
