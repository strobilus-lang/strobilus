use std::str::FromStr;
use strobilus::{
    Context, Entities, PolicySet, Request, StrobilusAuthorizer, parse_obligations_file,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let policies = PolicySet::from_str(&std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/examples/counter/policy.cedar"
    ))?)?;
    let entities = Entities::from_json_str(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/examples/counter/entities.json"
        ))?,
        None,
    )?;
    let obligations = parse_obligations_file(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/examples/counter/rules.strobilus"
    ))?;

    let mut authorizer = StrobilusAuthorizer::new(policies, obligations, entities);

    println!("--- Entity store BEFORE: {:?}", authorizer.to_json_value());

    let request = Request::new(
        r#"User::"Max""#.parse()?,
        r#"Action::"read""#.parse()?,
        r#"Document::"file.docx""#.parse()?,
        Context::empty(),
        None,
    )?;

    authorizer.is_authorized(request)?;

    println!("--- Entity store AFTER: {:?}", authorizer.to_json_value());

    Ok(())
}
