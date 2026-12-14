# Strobilus
This crate is the one intended to be used by users.

## Usage
```rust
let policies = PolicySet::from_str(&std::fs::read_to_string("./policy.cedar")?)?;
let entities = Entities::from_json_str(&std::fs::read_to_string("./entities.json")?, None)?;
let obligations = parse_obligations_file("./rules.strobilus")?;

// The stateful authorizer is represented by the StrobilusAuthorizer structure
let mut authorizer = StrobilusAuthorizer::new(policies, obligations, entities);

// Print the store before the authorization
println!(
    "--- Entity store BEFORE: {:?}",
    authorizer.to_json_value()
);

// Create the request for the authorizer
let request = Request::new(
    r#"User::"Max""#.parse()?,
    r#"Action::"read""#.parse()?,
    r#"Document::"file.docx""#.parse()?,
    Context::empty(),
    None
)?;

// Evaluate the request and run the obligation for the decision.
// If the obligation fails, the entity store is left unchanged and an
// `ObligationError` is returned; `err.decision()` still gives Cedar's
// decision, but access must not be granted on `Err`.
let decision = authorizer.is_authorized(request)?;

// Print the store after the authorization
println!(
    "--- Entity store AFTER: {:?}",
    authorizer.to_json_value()
);
```

## Concurrent authorizers
With the `concurrent` feature, `OptimisticAuthorizer` and `PessimisticAuthorizer` answer requests from several threads at once (`is_authorized` takes `&self`). The optimistic one runs each request on a snapshot of the entity store and validates what it read when it commits, retrying a bounded number of times before running the request alone; the pessimistic one runs one request at a time under a lock. With both, every request behaves as if `StrobilusAuthorizer` had run the requests one at a time.

## Examples
In the `./examples` directory, there are three examples you can run:
- `counter`, where after each request, a user's counter is decremented by one;
- `microservices`, in which two microservices (A and B, respectively) can communicate with each other until B communicates with C;
- `validator`, which typechecks a valid and an invalid set of obligations against a schema with `StrobilusValidator` and prints the errors.

## License
This project is licensed under the Apache-2.0 License.
