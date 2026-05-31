# Pinned AMD root keys (ARK)

`tee-verifier --ark-file` takes the **AMD root key (ARK)** for your CPU product
line as the trust anchor. Pinning it (rather than trusting whatever the bundle
ships) is what roots the whole chain in AMD silicon.

Obtain the ARK from AMD's KDS and save it here, e.g.:

```bash
# Milan (EPYC 7003)
curl -s https://kdsintf.amd.com/vcek/v1/Milan/cert_chain -o milan_chain.pem
# Genoa (EPYC 9004)
curl -s https://kdsintf.amd.com/vcek/v1/Genoa/cert_chain -o genoa_chain.pem
```

`cert_chain` contains `ASK` then `ARK`. Extract the **second** certificate (ARK)
into `milan.pem` / `genoa.pem`. Independently confirm its fingerprint against
AMD's published values before trusting it — this is a one-time, out-of-band step.

These files are intentionally **not** committed with real contents here; pin the
ARK you have verified yourself.
