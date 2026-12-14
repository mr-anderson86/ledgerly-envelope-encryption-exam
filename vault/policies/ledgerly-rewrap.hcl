# What the rewrap job may do in Vault, and nothing more:
#   - hand Vault a wrapped data key and get it back wrapped by the newest KEK version.
# Vault unwraps and re-wraps internally, so this identity never receives a plaintext data key.
# It can't create data keys, unwrap them, read, rotate or configure the KEK, or touch any other key.

path "transit/rewrap/ledgerly-kek" {
  capabilities = ["update"]
}
