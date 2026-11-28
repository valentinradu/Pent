# The judge

Status: the branch `next`, step 7.1 of `PLAN.md` (2026-11-28). This report
lists the security properties of the judge model of pentd
(`docs/design/pent.md`, section 8) and the test of each property. Step 7.1
loads the model; step 7.2 asks it, and the properties of the input and the
output come with that step.

## Scope

- `crates/pent-profile/src/gguf.rs`: the reader of the header of a GGUF
  file.
- `crates/pent/src/judge.rs`: the size limit, the load with llama.cpp
  (`llama-cpp-2`, CPU only), and the settings of the judge.
- `[judge]` in the global `pent.toml` (`JudgeSettings` in
  `pent-settings`).
- The build: llama.cpp is C++ code in the binary of pent. It builds with
  cmake and bindgen, with no OpenMP and with a static `libstdc++`, so the
  release stays one static musl binary.

## Threat model

The user downloads the model, often from a site that the user does not
control, so the file is untrusted input. A file that an attacker made can
try to:

- make pent load a large model that uses the memory and the CPU of the
  machine, with a header that claims a small size;
- make the reader of the header panic, loop without end or use memory
  without a limit;
- crash pentd in llama.cpp.

The sandboxed program cannot reach the settings or the model: the global
`pent.toml` is in the pent class, and pentd reads only that file.

## The properties

| ID | Property | Test |
|---|---|---|
| JU-1 | Pent refuses a model above 3.5 billion parameters before llama.cpp reads the file. The count is the sum of the elements of each tensor in the header, not a label of the metadata. A split model (`split.count` above 1) is refused: llama.cpp would load each file, and the count covers only the first one. The error names the exact count and the limit. | `judge::tests::a_model_above_the_limit_is_refused_before_llama_reads_it`, `judge::tests::a_split_model_is_refused`, `gguf::tests::the_count_of_the_files_of_a_split_model_is_read` |
| JU-9 | llama.cpp loads the file that pent checked: it gets `/proc/self/fd/N` of the open descriptor, so a change of the path after the check (a link, a download that goes on) cannot give it another file. | `judge::tests::a_real_model_loads` (the load goes through the descriptor); the change of the path: no test |
| JU-2 | The reader of the header reads only versions 2 and 3, and it has a limit for each count: 2^20 tensors and keys, 4 dimensions, 16 MiB for a string, 2^28 entries for an array, arrays nested two deep. The arithmetic is checked, and a length past the end of the file is an error. It skips each value and keeps no string in memory. | `gguf::tests::a_count_or_a_sum_out_of_range_is_refused`, `gguf::tests::a_length_past_the_end_of_the_file_is_an_error`, `gguf::tests::a_file_that_is_not_gguf_or_has_another_version_is_refused` |
| JU-3 | Each cut of a valid header gives an error, not a panic. | `gguf::tests::each_cut_of_a_header_is_an_error_and_no_panic` |
| JU-4 | A missing file, a directory, a FIFO or a file of another format is refused with an error that names the file. The open has `O_NONBLOCK`, so a FIFO does not block `pent check` or pentd. A valid header with no real model passes the check, and llama.cpp refuses it with an error, not a crash. | `judge::tests::a_missing_file_a_directory_or_another_format_is_refused`, `judge::tests::a_fifo_is_refused_at_once`, `judge::tests::llama_refuses_a_header_with_no_model_with_an_error` |
| JU-5 | Without `[judge] model` there is no judge. A model that pent refuses or that llama.cpp cannot load gives an error in the log of pentd, and pentd runs without a judge: the questions go to the human. `pent check` shows the state of the judge from the settings and the header, with no load. | `pent_settings::tests::the_judge_has_a_model_and_a_mode`; the log and `pent check`: no test |
| JU-6 | pentd reads the judge only from the global `pent.toml` (`ConfigLoader::load_global`). The path of the model is absolute or starts with `~/`; a relative path is an error of the file, because pentd and `pent check` have other working directories. | `pent_settings::tests::the_judge_has_a_model_and_a_mode` (the relative path); the global file: no test |
| JU-7 | pentd loads the model in a thread of its own, so it answers on `pentd.sock` at once, and its exit does not wait for a long load. A panic in the load gives an error in the log. The logs of llama.cpp go to `tracing`, not to stderr. pentd loads the model at each start, so the judge is warm at the first question (design, section 2). | No test. |
| JU-8 | A real model loads, through the descriptor of the checked file (JU-9). | `judge::tests::a_real_model_loads`, with a GGUF file in `PENT_TEST_JUDGE_MODEL`: CI downloads Qwen2.5-0.5B-Instruct (`q4_0`, 428 MB), pinned by its commit and its SHA-256. Without the variable the test skips. |

## Limits

- **llama.cpp itself reads the whole file** after the check. A file with a
  valid header and bad tensor data reaches the code of llama.cpp, which pent
  does not audit. The limit of JU-1 bounds the size, not the content.
- **The reader reads the bytes of a short skip** (up to 64 KiB) and seeks
  for a longer one, so the many short fields of a tokenizer cost no seek.
- **No fuzz target reads the header yet.** `docs/testing/fuzzing-and-coverage.md`
  names it as open.
- **The release build** (both musl targets) uses the toolchains of a
  pinned nixpkgs (`packaging/build-musl.sh`), in the release and in the CI
  job `musl`. The images of `cross` have GCC 9, which cannot build the ARM
  code of llama.cpp, and musl 1.2.5 has no `renameat2`, so the FUSE server
  calls the system call directly.
