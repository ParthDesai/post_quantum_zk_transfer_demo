# Description
This repository contains a demo of zero knowledge program for private lock and mint from ethereum to any privacy
preserving blockchain supporting risk0 zk proofs.

There are two different demos. One demo is using normal diffie hellman based key-exchange (which is not quantum secure)
and other demo is using post quantum ML-KEM-512 keypair. We are using same guest program for both to showcase that
transition to post quantum does not require updation of actual guest program.

# Running

## For quick development
```shell
RISC0_DEV_MODE=1 cargo run
```

## For release 
```shell
cargo run --release
```

