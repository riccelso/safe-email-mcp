# Safe Email MCP

Safe Email MCP exposes two stdio tools with an offline Wolf Defender Base guard. It reads local Maildirs directly. For IMAP it uses Himalaya v2.2.1 and runs only `envelope list` and `message read --raw` for mail operations, with explicit account and backend arguments and without a shell or the `--seen` flag. [Himalaya v2.2.1 release](https://github.com/pimalaya/himalaya/releases/tag/v2.2.1)

- `list_message_ids` takes an `account` and an optional `page` from 1 to 100. It returns up to 20 IDs as a JSON array in a text result. IMAP IDs are decimal UIDs. Maildir IDs are opaque tokens. Headers, filenames, flags and other envelope fields are discarded from the response.
- `read_plaintext` takes an `account` and one `id`. Use a decimal IMAP UID or a Maildir token from the same account's listing. The tool returns one untrusted inline `text/plain` body if both the guard and the navigation policy permit it.

Maildir retains up to 4,000 recently listed tokens per server process across all accounts. An unchanged entry keeps its token across listings in that process. Reads recheck the unique current entry in the configured inbox and verify its file identity. List the page again after a file or flag change, token eviction, or process restart.

## Install and provision

Requirements: Linux with procfs mounted at `/proc`, Python 3.11 or later, `/usr/bin/setpriv`, `/usr/bin/prlimit`, and a trusted Himalaya v2.2.1 executable. **Himalaya is required even for Maildir-only and synthetic configurations:** startup checks its version. For IMAP, the binary must also have IMAP support; check `himalaya --version` for `+imap`. Install the binary from the [official release](https://github.com/pimalaya/himalaya/releases/tag/v2.2.1), verify its provenance, and configure the account separately using the [Himalaya configuration reference](https://github.com/pimalaya/himalaya/blob/v2.2.1/config.sample.toml). The version check alone does not establish that the binary is trustworthy.

From a checkout, with `uv` 0.12.2 installed, build and install into a dedicated environment:

```sh
SOURCE_DATE_EPOCH=1700000000 uv build --out-dir ./dist
uv venv --python 3.14 .mcp-venv
uv pip install --python .mcp-venv/bin/python --no-deps ./dist/safe_email_mcp-0.1.0-py3-none-any.whl
uv venv --python 3.14 .wolf-venv
uv pip install --python .wolf-venv/bin/python -r requirements-wolf.txt
```

The MCP wheel has no third-party runtime dependencies. The build backend and its dependencies are pinned in `pyproject.toml`; offline builds require those dependencies in a local cache or wheelhouse. The separate Wolf environment is pinned in `requirements-wolf.txt` and tested on Linux x86_64 with CPython 3.14. For offline provisioning, supply trusted wheels. Neither process downloads model assets at runtime.

Download the two **Base**, not Small or Edge, assets from the exact pinned revision and verify their hashes before use. This example creates `./wolf-model`; choose a trusted location and use its absolute path in configuration:

```sh
mkdir -p wolf-model/onnx/int8_int4_embeddings_x86
base='https://huggingface.co/patronus-studio/wolf-defender-prompt-injection/resolve/5b63e45c79e11f54abb9bb2bcff1b0e2b45338f6'
curl -fL "$base/tokenizer.json?download=true" -o wolf-model/tokenizer.json
curl -fL "$base/onnx/int8_int4_embeddings_x86/model.onnx?download=true" -o wolf-model/onnx/int8_int4_embeddings_x86/model.onnx
(cd wolf-model && printf '%s\n' \
  '609d8f4c067cd3950f88594c5a802616cea245823836ef5848ee4fc40aab5b6f  tokenizer.json' \
  '7e8748dfd516bd2b8b755a4243158f695767dabcfc230010f2ff19d2a9b61bbb  onnx/int8_int4_embeddings_x86/model.onnx' | sha256sum -c -)
```

The worker also verifies both sizes and hashes at inference and fails closed on a mismatch. A different revision, quantization or model variant is not interchangeable merely because its filename matches. The worker caps input at 512 tokens, even though the upstream model card describes a larger context window.

## Configure the service

Launch `.mcp-venv/bin/safe-email-mcp` or run `python3 -B -m safe_email_mcp` from the checkout. The MCP client must pass the following environment variables to the server process:

| Variable | Value |
| --- | --- |
| `SAFE_EMAIL_HIMALAYA` | Absolute path to the Himalaya executable |
| `SAFE_EMAIL_HIMALAYA_CONFIG` | Absolute path to one dedicated, operator-managed TOML file. The path and its resolved target must be free of `:`, `$` and `~`. |
| `SAFE_EMAIL_ACCOUNTS` | JSON object mapping 1–32 account aliases to pinned backends. Supported values are `imap` and `maildir`. |
| `SAFE_EMAIL_WOLF_PYTHON` | Absolute path to Python in the Wolf worker environment |
| `SAFE_EMAIL_WOLF_MODEL_DIR` | Absolute path to the directory containing the pinned Wolf tokenizer and ONNX model |

For example, set `SAFE_EMAIL_ACCOUNTS='{"support":"imap","archive":"maildir"}'` for TOML sections `[accounts.support]` and `[accounts.archive]`. Aliases are case-sensitive and match `[a-z0-9][a-z0-9_-]{0,31}`. Production requests must provide an account explicitly. Keep the alias with each listed ID and use that same alias to read it. **IMAP UIDs are not bound to a previous listing or to an account by the service:** the same numeric UID can refer to different messages in different aliases, and a valid UID can be read without first listing it. Maildir tokens, by contrast, are bound to their account and process. Himalaya resolves `--mailbox INBOX` through the trusted config, selects that IMAP mailbox and fetches by UID with `BODY.PEEK[]`. A mailbox recreation or `UIDVALIDITY` change can make a previously listed UID refer to a different message in the configured mailbox. [Himalaya configuration](https://github.com/pimalaya/himalaya/blob/v2.2.1/config.sample.toml) · [IMAP fetch implementation](https://github.com/pimalaya/himalaya/blob/v2.2.1/src/imap/backend.rs)

Any `gmail`, `msgraph` or `jmap` entry rejects the whole allowlist before Himalaya runs. These backends fetch bodies by account-wide ID. A message can move after a listing, so a listed ID cannot establish inbox membership at fetch time. [Gmail fetch](https://github.com/pimalaya/himalaya/blob/v2.2.1/src/gmail/backend.rs) · [Graph fetch](https://github.com/pimalaya/himalaya/blob/v2.2.1/src/msgraph/backend.rs) · [JMAP fetch](https://github.com/pimalaya/himalaya/blob/v2.2.1/src/jmap/backend.rs)

Set `root` under `[accounts.<alias>.maildir]` to an absolute, literal path. The default mailbox directory is `INBOX`. A global or per-account `mailbox.alias.inbox` can select a single directory name under that root. The root path and the mailbox's `cur`, `new` and `tmp` directories must be free of symlinks. The service pins the opened `cur` and `new` directories for its lifetime and only accepts single-link regular message files. The message basename is the full filename in `new` and the part before the first `:2,` flag separator in `cur`. Supported basenames match `[A-Za-z0-9_][A-Za-z0-9_.+,=@-]{0,254}`.

Each page scans both pinned directories before returning up to 20 tokens, ordered by descending file modification time and then descending basename. An unsupported basename, a nonregular or multiply linked entry, a duplicate basename, a stat failure, or a detected directory change rejects the entire page with a generic tool error. The scan is limited to 20,000 entries per operation and excludes `tmp`. Directory metadata checks can detect some concurrent changes. Each page is a fresh scan, so mailbox changes can shift page boundaries between requests. A read checks the requested token's matching basename and can fail transiently during a delivery or flag change.

The provider controls the IMAP credential's permissions. To enforce read-only access at the provider, use a dedicated identity with read-only permissions on the intended mailbox. For Maildir, use filesystem permissions or a read-only mount to enforce read-only access.

Use a dedicated config with only the intended aliases and trusted credential helpers. Keep credentials and refresh state outside the repository, MCP inputs, environment and argv. The service pins the Himalaya executable and config by open descriptor and verifies the version banner on the same executable it will use. A remote-only config stays opaque to Python. When a Maildir account is configured, Python parses up to 256 KiB of the TOML in memory to locate its mailbox. Config contents are never passed to the guard. Publish config and executable updates by atomic replacement and start a new MCP process to pick them up. The service assumes that these files stay immutable in place and that the configured Python environment, credential helpers and dependencies are operator-controlled.

Each child starts with a private temporary home, working directory and XDG directories, an explicit environment, a restrictive umask and only the piped standard streams. `setpriv --no-new-privs` prevents privilege gains through `execve`, including set-user-ID binaries and file capabilities. The CLI, credential helpers, Wolf worker and their dependencies are trusted, operator-controlled code. They retain the service account's filesystem, network and process permissions.

The runner signals the child's process group on completion or timeout. A descendant that creates a new session or changes its process group can survive cleanup, including after the MCP returns a result. Limits apply per process, so descendants can consume resources in aggregate. For a containment boundary, run the service and its children under an OS-managed supervisor that can terminate the entire service cgroup and enforce filesystem, credential and network restrictions.

For synthetic local runs, set `SAFE_EMAIL_MOCK_MAILDIR` to an absolute path containing `INBOX/cur`, `INBOX/new` and `INBOX/tmp` in place of the production config and allowlist. Use numeric fixture filenames such as `INBOX/new/1`. The synthetic fixture account allows tool calls to omit `account`. Missing or invalid startup settings leave MCP initialization available and mail operations unavailable.

## Plain text, Wolf Defender Base and the navigation policy

The MIME parser selects one inline `text/plain` presentation. It skips attachments, named parts, HTML alternatives and enclosed messages, and rejects ambiguous or malformed MIME, invalid transfer encodings, unsupported charsets, markup-like content and control characters.

Use the tokenizer and `onnx/int8_int4_embeddings_x86/model.onnx` from `patronus-studio/wolf-defender-prompt-injection` revision `5b63e45c79e11f54abb9bb2bcff1b0e2b45338f6`. The worker verifies artifact sizes and SHA-256 digests and loads the verified bytes. It runs CPU inference and blocks at an injection probability of 0.5 or higher. Each body must fit a single 512-token window including special tokens. The worker disables truncation and verifies that token offsets cover every non-whitespace character. The pinned tokenizer applies its own normalization. The MCP sends the exact decoded presentation, with MIME transfer decoding, charset decoding and CRLF-to-LF conversion applied, to the worker before applying the navigation policy. It requires a full allow verdict tied by SHA-256 to those exact UTF-8 bytes. Missing assets, incomplete coverage, invalid verdicts, nonzero exits, stderr or a timeout withhold the body. [Pinned model revision](https://huggingface.co/patronus-studio/wolf-defender-prompt-injection/tree/5b63e45c79e11f54abb9bb2bcff1b0e2b45338f6)

The default navigation policy allows a limited plain-prose character set and checks ambiguous punctuation and tokens. It withholds bodies containing common URI and email delimiters, Markdown link or image syntax, dotted hosts or IP addresses, percent escapes, HTML entities, common obfuscations such as spelled-out `dot`, and ambiguous long tokens. It also checks short alphanumeric Base64 and hexadecimal forms for decoded navigation or ambiguous syntax. These checks can withhold legitimate text such as timestamps, abbreviations, decimals, identifiers and unsupported punctuation or Unicode forms.

If the navigation policy triggers, the tool returns `isError: true` and a visible notice that it withheld the entire body. The notice omits excerpts and destinations. `result._meta.emailRead` records `trust: "untrusted"`, `bodyStatus: "withheld"` and `reason: "navigation_policy"`. A released body is returned verbatim with `trust: "untrusted"` and `bodyStatus: "returned"`. Clients should display mail as literal text with linkification and previews disabled.

Wolf and the navigation policy are defense in depth. Neither provides a security boundary. Wolf can miss malicious content, and ordinary-language instructions, dotless hostnames and arbitrary encodings or obfuscations can survive the checks. Treat returned mail as quoted data. Keep actions and access decisions grounded in trusted user instructions. The adapter never fetches links.

The server handles one request at a time. Each process permits up to 20 mail tool invocations in a rolling 60-second window measured from their start times. Both tools and all accounts share the budget. Accepted invocations that fail still count. Invalid calls, protocol methods such as `ping` and calls rejected by the limiter use no slots. One mail operation can be in flight, including its Wolf check. At capacity the tool returns a retryable error immediately. A process restart resets the budget, and separate processes have independent budgets.

Request and response frames and envelope output are capped at 64 KiB, raw mail at 256 KiB, decoded text at 32 KiB and guard output at 1 KiB. MIME parsing caps the number of entities and nesting depth at 64 and 10. Himalaya mail operations have a 4-second deadline and 512 MiB address-space cap. Wolf has a 15-second deadline and 2 GiB cap. Large messages may exceed the bounds even when their plain text is short.

## License

This project is available under the [MIT License](LICENSE). Wolf Defender and other dependencies retain their own licenses.

## Test locally

Run `python3 -B -m unittest discover -v` for the default offline tests. Set only `SAFE_EMAIL_HIMALAYA`, `SAFE_EMAIL_WOLF_PYTHON` and `SAFE_EMAIL_WOLF_MODEL_DIR` to include the integration tests. They write their own temporary config and synthetic Maildir and check the real Himalaya CLI contract, real Wolf verdicts, withholding an unsafe navigation request after Wolf allows it, damaged-model rejection and preservation of message bytes and seen flags. All mail used by the suite is synthetic.
