use std::error::Error;

use strobilus::{Schema, StrobilusValidator, parse_obligations_file};

/// Line and column (from 1) of a byte offset in `src`.
fn line_col(src: &str, offset: usize) -> (usize, usize) {
    let before = &src[..offset];
    let line = before.matches('\n').count() + 1;
    let col = before.rsplit('\n').next().map_or(0, |l| l.chars().count()) + 1;
    (line, col)
}

fn validate(schema: &Schema, file: &str) -> Result<(), Box<dyn Error>> {
    let path = format!("{}/examples/validator/{file}", env!("CARGO_MANIFEST_DIR"));
    let obligations = parse_obligations_file(&path)?;
    let result = StrobilusValidator::new(obligations, schema.clone()).validate();

    println!(
        "--- {file}: {}",
        if result.is_valid() {
            "valid"
        } else {
            "invalid"
        }
    );
    for error in result.errors() {
        match error.source_loc() {
            Some(loc) => {
                let (line, col) = line_col(&loc.src, loc.start());
                println!("error at {line}:{col}: {error}");
            }
            None => println!("error: {error}"),
        }
    }
    for warning in result.warnings() {
        println!("warning: {warning}");
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let schema_src = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/examples/validator/schema.cedarschema"
    ))?;
    let (schema, _warnings) = Schema::from_cedarschema_str(&schema_src)?;

    validate(&schema, "rules.strobilus")?;
    validate(&schema, "invalid.strobilus")?;
    Ok(())
}
