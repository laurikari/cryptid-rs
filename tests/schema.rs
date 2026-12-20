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
fn openapi_model_references_both_id_types() {
    use utoipa::{OpenApi, PartialSchema, ToSchema};

    type GroupId = Field<Group>;

    #[derive(ToSchema)]
    #[allow(dead_code)]
    struct Membership {
        group: GroupId,
        team: TeamId,
    }

    #[derive(OpenApi)]
    #[openapi(components(schemas(Membership)))]
    struct Api;

    let doc = serde_json::to_value(Api::openapi()).unwrap();
    let schemas = &doc["components"]["schemas"];
    let properties = &schemas["Membership"]["properties"];
    assert_ne!(Field::<Team>::name(), GroupId::name());
    check_schema(serde_json::to_value(Field::<Team>::schema()).unwrap());
    assert_eq!(
        properties["group"]["$ref"],
        "#/components/schemas/Cryptid_org_7Egroup"
    );
    assert_eq!(properties["team"]["$ref"], "#/components/schemas/TeamId");
    assert_eq!(
        schemas["Cryptid_org_7Egroup"]["pattern"],
        "^org~group_[0-9A-Za-z]+$"
    );
    check_schema(schemas["TeamId"].clone());
}

#[cfg(feature = "schemars")]
#[test]
fn json_schema() {
    use schemars::{JsonSchema, schema_for};
    assert_ne!(Field::<Team>::schema_id(), Field::<Group>::schema_id());
    check_schema(schema_for!(Field<Team>).into());
    #[cfg(feature = "derive")]
    {
        assert_eq!(TeamId::schema_name(), "TeamId");
        check_schema(schema_for!(TeamId).into());
    }
}
