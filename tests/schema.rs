#![cfg(any(feature = "schemars", feature = "utoipa"))]

use cryptid_rs::{Field, TypeMarker};

#[derive(Debug)]
struct Team;
impl TypeMarker for Team {
    fn name() -> &'static str {
        "org.team"
    }
}

#[derive(Debug)]
struct Group;
impl TypeMarker for Group {
    fn name() -> &'static str {
        "org~group"
    }
}

#[cfg(feature = "derive")]
#[derive(Debug, cryptid_rs::CryptidField)]
#[cryptid(prefix = "org.team")]
struct TeamId(Field<TeamIdMarker>);

fn check_schema(schema: serde_json::Value) {
    assert_eq!(schema["type"], "string");
    assert_eq!(schema["pattern"], r"^org\.team_[0-9A-Za-z]+$");
}

#[cfg(feature = "utoipa")]
#[test]
fn openapi() {
    use utoipa::{PartialSchema, ToSchema};
    assert_ne!(Field::<Team>::name(), Field::<Group>::name());
    assert!(!Field::<Group>::name().contains('~'));
    check_schema(serde_json::to_value(Field::<Team>::schema()).unwrap());
    assert_eq!(TeamId::name(), "TeamId");
    check_schema(serde_json::to_value(TeamId::schema()).unwrap());
}

#[cfg(feature = "schemars")]
#[test]
fn json_schema() {
    use schemars::{schema_for, JsonSchema};
    assert_ne!(Field::<Team>::schema_id(), Field::<Group>::schema_id());
    check_schema(schema_for!(Field<Team>).into());
    #[cfg(feature = "derive")]
    {
        assert_eq!(TeamId::schema_name(), "TeamId");
        check_schema(schema_for!(TeamId).into());
    }
}
