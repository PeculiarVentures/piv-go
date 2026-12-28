# Simulator APDU baseline

`TestSimulatorAPDUBaseline` recorded these exchanges from six in-memory cards at `3d7d593`. The test declares which catalog image sets up each model. The scenarios use a fixed synthetic CHUID and write a fixed synthetic certificate, so both objects are compared byte for byte.

Each entry records the command (`>`), response including its status word (`<`), or typed exchange error (`!`). Simulator events (`@`) record the command class, status, selector when available, revision changes, counter changes, and injected faults. `Problems` records the diagnostics while the injected fault is pending and after the deliberate final probe.

Each `xx` stands for one masked byte. The test masks the PIN digits and the random management challenge and proof without masking their APDU or TLV framing. It checks each serial against the same card's generated serial before masking the serial field. For generated P-256 public keys, it checks that the point is valid and matches the metadata when supported, then masks the two coordinates. All command lengths, response lengths, status words, and other bytes are compared exactly.

Run the baseline from the repository root.

```sh
go test ./emulator/sim -run '^TestSimulatorAPDUBaseline$' -count=1
```

For an intentional change in recorded behavior, regenerate the fixtures and review the resulting diff.

```sh
go test ./emulator/sim -run '^TestSimulatorAPDUBaseline$' -count=1 -args -update-simulator-apdu-baseline
```
