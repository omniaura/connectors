package connectors

import (
	"net/http"

	"github.com/omniaura/go-kit/errs"
)

// Errors follow the go-kit errs contract: the message is safe to show a
// person; the cause and upstream detail are server-only.
var (
	// ErrCredentialsRejected means the app answered the credential check
	// with 401 or 403.
	ErrCredentialsRejected = errs.NewFactory(http.StatusUnprocessableEntity,
		"The app rejected these credentials. Check the key and try again.",
		errs.WithCode("connector_credentials_rejected"), errs.WithAction(errs.ActionUpdateSettings))
	// ErrMissingCredentials means a credential field the app needs is empty.
	ErrMissingCredentials = errs.NewFactory(http.StatusUnprocessableEntity,
		"This app needs credentials before it can be used.",
		errs.WithCode("connector_credentials_missing"), errs.WithAction(errs.ActionUpdateSettings))
	// ErrCheckUnavailable means the credential check could not reach a
	// verdict: a network failure, a 5xx, or an unexpected status.
	ErrCheckUnavailable = errs.NewFactory(http.StatusBadGateway,
		"Couldn't check these credentials with the app right now. Try again in a moment.",
		errs.WithCode("connector_check_unavailable"), errs.WithAction(errs.ActionRetry))
	// ErrNoCheck means the manifest declares no credential check.
	ErrNoCheck = errs.NewFactory(http.StatusNotImplemented,
		"This app has no way to check credentials before they are saved.",
		errs.WithCode("connector_no_check"))
	// ErrUnknownTool means the tool name is not one this connector offers.
	ErrUnknownTool = errs.NewFactory(http.StatusNotFound,
		"That tool isn't available for this app.",
		errs.WithCode("connector_unknown_tool"))
	// ErrInvalidArguments means the call's arguments do not fit the tool.
	ErrInvalidArguments = errs.NewFactory(http.StatusBadRequest,
		"The tool call's arguments don't match what the tool accepts.",
		errs.WithCode("connector_invalid_arguments"), errs.WithAction(errs.ActionFixInput))
	// ErrRequestFailed means the request never got an HTTP answer.
	ErrRequestFailed = errs.NewFactory(http.StatusBadGateway,
		"Couldn't reach the app. Try again in a moment.",
		errs.WithCode("connector_request_failed"), errs.WithAction(errs.ActionRetry))
	// ErrSpecUnavailable means the OpenAPI document could not be loaded.
	ErrSpecUnavailable = errs.NewFactory(http.StatusBadGateway,
		"Couldn't load this app's API description.",
		errs.WithCode("connector_spec_unavailable"))
	// ErrConfirmationRequired means a security-sensitive tool was called
	// without explicit host-enforced user confirmation.
	ErrConfirmationRequired = errs.NewFactory(http.StatusPreconditionRequired,
		"This action requires explicit user confirmation before it can run.",
		errs.WithCode("connector_confirmation_required"), errs.WithAction(errs.Action("confirm")))
	// ErrRateLimited means the app rejected the call due to rate limiting.
	ErrRateLimited = errs.NewFactory(http.StatusTooManyRequests,
		"The app is rate-limiting requests right now. Wait a moment and try again.",
		errs.WithCode("connector_rate_limited"), errs.WithAction(errs.ActionWait))
	// ErrAuthRevoked means the user's OAuth authorization expired or was
	// revoked and the account must be reconnected.
	ErrAuthRevoked = errs.NewFactory(http.StatusUnauthorized,
		"Your authorization for this app has expired or been revoked. Reconnect the app to continue.",
		errs.WithCode("connector_auth_revoked"), errs.WithAction(errs.ActionReconnect))
	// ErrSubscriptionRequired means the connected account lacks a required
	// plan or subscription for the requested capability.
	ErrSubscriptionRequired = errs.NewFactory(http.StatusPaymentRequired,
		"This feature requires an active subscription on the connected account.",
		errs.WithCode("connector_subscription_required"), errs.WithAction(errs.ActionUpgrade))
	// ErrOAuthFailed means an OAuth 2 token exchange, refresh or revocation
	// request failed without indicating a revoked user grant.
	ErrOAuthFailed = errs.NewFactory(http.StatusBadGateway,
		"Couldn't complete OAuth sign-in with the app. Try again in a moment.",
		errs.WithCode("connector_oauth_failed"), errs.WithAction(errs.ActionRetry))
)
