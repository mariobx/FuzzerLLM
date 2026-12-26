#![forbid(unsafe_code)]

use std::sync::Arc;

use axum::{http::StatusCode, response::IntoResponse, routing::post, Json, Router};
use serde::Deserialize;

use crate::state::AppState;
use crate::taint_grammar_routes::decode_hex_capped;
use arena_runner::mutation_recipe::{apply_mutation_recipe, MutationRecipe};
use arena_runner::stopping_rule::{evaluate_stopping_rule, StoppingInput};

const MAX_RECIPE_OPS: usize = 64;
const MAX_INPUT_HEX_BYTES: usize = 2048;

#[derive(Debug, Clone, Deserialize)]
pub struct RecipeApplyRequest {
    pub input_hex: String,
    pub recipe: MutationRecipe,
    #[serde(default)]
    pub max_output_bytes: Option<usize>,
}

fn validate_recipe(req: &RecipeApplyRequest) -> Result<(), String> {
    if req.recipe.ops.len() > MAX_RECIPE_OPS {
        return Err(format!(
            "recipe ops exceeds max of {MAX_RECIPE_OPS} entries (got {})",
            req.recipe.ops.len()
        ));
    }
    Ok(())
}

async fn handle_recipe_apply(Json(req): Json<RecipeApplyRequest>) -> impl IntoResponse {
    if let Err(msg) = validate_recipe(&req) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": msg })),
        )
            .into_response();
    }
    let input = match decode_hex_capped(&req.input_hex, MAX_INPUT_HEX_BYTES) {
        Ok(bytes) => bytes,
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": msg })),
            )
                .into_response();
        }
    };
    let cap = req.max_output_bytes.unwrap_or(2048).clamp(16, 4096);
    let report = apply_mutation_recipe(&input, &req.recipe, cap);
    (StatusCode::OK, Json(report)).into_response()
}

async fn handle_stopping_rule(Json(req): Json<StoppingInput>) -> impl IntoResponse {
    let report = evaluate_stopping_rule(&req);
    (StatusCode::OK, Json(report)).into_response()
}

pub fn recipe_stopping_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/v1/mutator/recipe-apply", post(handle_recipe_apply))
        .route("/api/v1/campaigns/stopping-rule", post(handle_stopping_rule))
}

#[cfg(test)]
mod tests {
    use super::*;
    use arena_runner::mutation_recipe::RecipeOp;

    #[test]
    fn router_builds_without_panicking() {
        let _router = recipe_stopping_router();
    }

    #[test]
    fn recipe_op_cap_accepts_limit_and_rejects_oversized() {
        let op = RecipeOp::Truncate { new_len: 4 };
        let at_limit = RecipeApplyRequest {
            input_hex: "00".to_string(),
            recipe: MutationRecipe {
                recipe_id: "cap".to_string(),
                ops: vec![op.clone(); MAX_RECIPE_OPS],
            },
            max_output_bytes: None,
        };
        assert!(validate_recipe(&at_limit).is_ok());

        let oversized = RecipeApplyRequest {
            input_hex: "00".to_string(),
            recipe: MutationRecipe {
                recipe_id: "cap".to_string(),
                ops: vec![op; MAX_RECIPE_OPS + 1],
            },
            max_output_bytes: None,
        };
        assert!(validate_recipe(&oversized).is_err());
    }
}