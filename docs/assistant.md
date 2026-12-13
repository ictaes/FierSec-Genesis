# Ask FierSec (optional add-on)

Ask FierSec answers questions about FierSec in plain language, for example:

- "Why is example.com blocked?"
- "What did FierSec block lately?"
- "When did Defender last stop malware?"
- "How do I unblock a site I trust?"

It runs a small AI model **on your PC**. Your questions and logs never
leave it. It isn't part of the main installer; you add it only if you want
it.

## What it needs

| | |
| --- | --- |
| Download | `AskFierSec-Setup.exe` (small), then the AI model once, about 2.5 GB |
| Disk | about 2.6 GB |
| Memory | about 3 to 4 GB while it's open; it closes the AI after 15 minutes without questions |
| Speed | a few seconds per answer with a graphics card, roughly 10 to 40 seconds on the processor alone |
| Windows | 64-bit (x64), with FierSec Genesis installed |

## Install

1. Install FierSec Genesis first.
2. Get `AskFierSec-Setup.exe` from this repo's
   [Releases](https://github.com/ictaes/FierSec-Genesis/releases) (the
   release called *Ask FierSec add-on*). It isn't code-signed, so Windows
   SmartScreen may warn: **More info**, then **Run anyway**.
3. Open it from the FierSec window (**Ask FierSec**), the tray menu, or the
   Start menu. The first time, click **Download the model**. The download
   can be paused and picks up where it stopped, and it's checked against
   its published SHA-256 before it's used.

Remove it in **Settings > Apps > Ask FierSec**. Uninstalling FierSec
Genesis removes it too.

## How it works, and why it's safe

- **FierSec finds the facts, the AI only words them.** Each time you ask,
  the add-on reads, fresh: whether blocking is on, the last 24 hours'
  stats, the domains your question names (would they be blocked now, by
  which rule and list, and their recent lookups), the latest blocked
  lookups, malware and phishing sites stopped, and Microsoft Defender's
  status and threat history. A short FierSec guide is included too.
- **It can only read.** It sends only GET requests to AdGuard Home on this
  PC (using the password the FierSec app already keeps), and only reads
  Defender's status. It has no way to change settings, unblock sites or
  run anything, and the AI has no tools. When something needs doing, it
  tells you the steps.
- **Logs are treated as untrusted.** Domain names, filter rules, list names
  and file names can be chosen by strangers, so they're cut short, have
  markup and hidden characters removed, and are given to the AI marked as
  data, with instructions never to follow anything written in them.
  Answers are shown as plain text, and links in them aren't clickable.
- **Local only.** The AI engine is [llama.cpp](https://github.com/ggml-org/llama.cpp)
  (MIT), listening only on `127.0.0.1` on a random port with a random key,
  started when the window opens and closed with it. It runs with
  `--offline`. The model is
  [Qwen3 4B Instruct 2507](https://huggingface.co/unsloth/Qwen3-4B-Instruct-2507-GGUF)
  (Apache 2.0), 4-bit, stored in `%LOCALAPPDATA%\FierSec\Assistant\models`.
- **It can be wrong.** It's a small model. For anything important, check
  the AdGuard Home panel's Query log or Windows Security > Protection
  history.

## Updates

Ask FierSec updates separately from FierSec: its window checks once a day
(and on **Check for updates**) for a newer *Ask FierSec add-on* release,
checks the download's SHA-256, and installs it after a Windows prompt.
The model you downloaded is kept.

For maintainers: the add-on lives in `assistant/`. Bump `assistant/VERSION`
in a pull request; when it's merged to main, the *Ask FierSec add-on*
workflow builds `AskFierSec-Setup.exe` and publishes it as release
`assistant-vX.Y.Z`. Those releases are never marked *latest*, so the main
app's own update check isn't affected. To change the model, update
`assistant/model.json` (the workflow checks its SHA-256 and size against
Hugging Face). The bundled llama.cpp is the newest release with a Windows Vulkan build (checked against GitHub's published SHA-256), unless `LLAMA_TAG` pins one in
`assistant/installer/build.sh`.
