# What the ledgerly app may do in Vault, and nothing more:
#   - ask Transit for a new data key (returned in plaintext and wrapped by the KEK)
#   - unwrap a data key it stored earlier
# It can't read or export the KEK, rotate it, re-wrap, or touch any other key.

path "transit/datakey/plaintext/ledgerly-kek" {
  capabilities = ["update"]
}

path "transit/decrypt/ledgerly-kek" {
  capabilities = ["update"]
}
