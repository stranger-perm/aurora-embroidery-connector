# PES to ZHS converter for Aurora and ZigZag

These sources are adapted from ZigZag 0.1.27 (Apache-2.0), upstream commit dc90ddc2c701c8f65eebd5fd4554d439a1dec8a7. The conversion is separate from the GUI and does not need the embroidery machine. See root NOTICE and LICENSE.

Build in a clean working copy of [ZigZag](https://github.com/simpsoka/zigzag), pinned to that revision. Copy convert.rs to examples/aurora_convert.rs and encode.rs to examples/encode.rs, then run from the ZigZag root:

```sh
cargo build --example aurora_convert --no-default-features
cargo run --example aurora_convert --no-default-features -- input.pes output.zhs 50 70
```

For 120 × 180 use arguments 120 180. Check the output dimensions and stitch count before staging. The converter preserves needle paths and color runs, does not infer trim commands, and validates travel including jumps. The source was used for previous physical tests; a clean independent build of this published source has not yet been verified. The standalone Python API requires a valid ZHS file, not PES directly.

