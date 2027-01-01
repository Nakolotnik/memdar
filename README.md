# memdar

[![CI](https://github.com/Nakolotnik/memdar/actions/workflows/ci.yml/badge.svg)](https://github.com/Nakolotnik/memdar/actions/workflows/ci.yml)

**Which process ate my RAM while I was away?** memdar records Linux process memory in SQLite. Rewind finds the point when available memory was lowest and shows what was running then.

## Try it

Download the Linux archive for your architecture and its matching `.sha256` file from [GitHub Releases](https://github.com/Nakolotnik/memdar/releases/latest). In the download directory, run

```sh
name="memdar-v0.1.0-$(uname -m)-unknown-linux-musl"
sha256sum -c "$name.tar.gz.sha256"
tar -xzf "$name.tar.gz"
"./$name/memdar" --version
```

To build from source on Linux with Rust 1.88 or newer and a C compiler, run

```sh
cargo install --locked --tag v0.1.0 --git https://github.com/Nakolotnik/memdar.git
memdar run --once
memdar rewind
```

For continuous history, leave `memdar run` running in one terminal. It samples every 15 seconds and keeps 14 days by default. Press Ctrl+C to stop recording. Open `memdar` in another terminal for the live process tree and leak view.

## Investigate a slowdown

| Question | Command |
| --- | --- |
| When was available memory lowest in the last six hours? | `memdar rewind --since 6h` |
| What was running just before 14:30 today, local time? | `memdar rewind --at 14:30 --since 30m` |
| Which processes keep showing up in the top ten? | `memdar report --since 24h --top 5` |
| Which processes have grown steadily? | `memdar leaks --since 2h` |
| How do current heavy users compare with the last week? | `memdar top --since 7d` |

Rewind compares group RSS with the earliest sample in the window when one is available. RSS can count shared pages multiple times. For process rankings, memdar uses proportional set size (PSS) when readable and falls back to RSS. A growth trend is a lead to investigate, not proof of a leak.

## Keyboard

Use **Tab** to switch between processes and leaks, **/** to filter, **t** to toggle the tree and **o** to change sorting. Move with **↑** and **↓**, fold a branch with **Enter**, refresh with **r** and quit with **q**. **x** opens a process termination prompt.

## Local history

The database defaults to `$XDG_DATA_HOME/memdar/history.db`, usually `~/.local/share/memdar/history.db`. Use the same `--db PATH` for recording and reading. Run `memdar prune --keep 7d` to delete records older than a week.

The recorder skips command-line arguments by default. The live inspector can still display them. Only use `memdar run --include-cmdline` if you accept storing potentially sensitive arguments in plain text. Earlier recordings are unchanged. `memdar report --by cmdline` falls back to process names for rows without arguments.

## Development

```sh
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

## License

[MIT](LICENSE) © 2027 Nakolotnik
