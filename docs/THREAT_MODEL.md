# Threat model

What can go wrong when the pipeline reads logs that an attacker may have written. The detection rules
themselves are covered in [RULES_CATALOG.md](RULES_CATALOG.md).

## What is protected

- **The analyst's judgement.** A summary must not hide, excuse or invent activity.
- **The log data.** It holds host names, accounts and commands.
- **The computer running the pipeline.**

## What is trusted

| Input | Trusted? | Why |
|---|---|---|
| Log files | No | Command lines, file names and scripts are written by whoever ran them |
| Downloaded datasets | No | Third-party files that hold real attack commands |
| Language model answers | No | The model reads log text and can be wrong |
| Rules, prompt and action list | Yes | Part of this repository |
| `model.joblib` | Only if built here | Loading one from someone else can run code |

## Threats and answers

| Threat | Answer | What remains |
|---|---|---|
| Text in a log gives the language model orders (prompt injection) | Log text is sent as JSON data inside a tag it cannot close, without invisible characters. The answer must pass the verifier, which also rejects sentences copied from a command | The model can still follow an order in its own words if it contains no false fact. `reports/summaries.md` measures this |
| The model calls an attack harmless | The verifier rejects all-clear wording. Severity is taken from the rules | Unusual wording can get past the word list |
| The model leaves out the worst alert | A summary must cite one of the most severe alerts | Less severe alerts can be missing. The full timeline stays available |
| The model invents hosts, accounts, addresses, files or techniques | Each must appear in the incident, and in the cited alert for timeline entries | Wrong statements about real facts are not found, such as naming the wrong program as the cause. The manual review in `reports/summaries.md` shows how often that happens |
| A log makes the summary recommend a harmful step or website | Actions come from a fixed list. Web addresses are rejected | None known |
| Log data leaves the computer | Only a model server on this computer is accepted. Proxy settings are ignored, and cloud models are refused | Ollama itself is trusted |
| A password in a command line ends up in a summary | None. Summaries need the same protection as the logs | Masking them would also hide evidence |
| A huge incident floods the model | At most 12 alerts and 400 characters each are sent, and the summary input says how many are missing | Details outside the cut are only in the timeline |
| A damaged or hostile log file breaks the reader | Records that cannot be read are reported and skipped. Files are only read, never run | Bugs in the EVTX parser |
| A dataset is changed at its source | Downloads are pinned and checked by SHA-256 | None known |
| Log text runs as a script in the dashboard | React shows it as text, and the server's content security policy forbids foreign and inline scripts | None known |
| A website opened in the same browser reads the log data or starts the language model | The server listens on 127.0.0.1 only, answers no other host name, sends no CORS headers and refuses drafts asked for by other origins | Programs on this computer can use the API, as it has no login |

There are no secrets: the local model needs no API key. If a cloud provider is ever added, its key
belongs in `.env`, which git ignores.
