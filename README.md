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

## License
This project is licensed under the Apache-2.0 License.
