"""SDK contract for the authenticated Keeper history feed."""

from scitex_sdk.app.api_plugin import (
    ApiError,
    ApiField,
    ApiPlugin,
    ApiRoute,
    ApiSchema,
    AuthScope,
    RateLimit,
)

PLUGIN = ApiPlugin(
    id="scitex-security",
    title="Keeper",
    api_version="1",
    routes=(
        ApiRoute(
            path="history",
            methods=("GET",),
            rate=RateLimit(rate_class="interactive", compute_cost="light"),
            response=ApiSchema(
                name="KeeperHistory",
                fields=(
                    ApiField(name="total", type="integer"),
                    ApiField(
                        name="events",
                        type="array",
                        description="Newest verified audit events first.",
                    ),
                ),
            ),
            errors=(
                ApiError(
                    code="operator_required",
                    status=403,
                    message="Operator access required.",
                ),
                ApiError(
                    code="method_not_allowed",
                    status=405,
                    message="Use GET to read Keeper history.",
                ),
                ApiError(
                    code="history_unavailable",
                    status=503,
                    message="Keeper history is unavailable.",
                ),
            ),
            auth=AuthScope(project_scope="none", session=True),
            handler="scitex_security._django.views:history_api",
            read_only=True,
        ),
    ),
)
