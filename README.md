# Strobilus
Strobilus is a domain-specific language for expressing and evaluating stateful access control policies.

## Structure
```
crates/
 |- strobilus (API)
 |- strobilus-core (Strobilus implementation)
```

## API note
Unlike Cedar, Strobilus' Authorizer incorporates an interpreter for the commands.
So, in order to maintain "compatibility" with the Cedar API usage, the function `is_authorized` will evaluate a policy and execute an obligation.

`is_authorized` returns `Result<Decision, ObligationError>`. The obligation runs as a transaction: if it fails, the entity store is left exactly as it was before the request and the error still carries Cedar's decision (`err.decision()`). A policy enforcement point must not grant access on `Err`.

## License
This project is licensed under the Apache-2.0 License.
