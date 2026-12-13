//go:build prod

package constants

// InstanceID is the unique identifier for the application instance.
// This should be overridden at build time using ldflags:
// -ldflags "-X 'github.com/irbis-sh/zen-desktop/internal/constants.InstanceID=<uuid>'"
// If not overridden, falls back to a default UUID.
var InstanceID = "61d8cb1b-f967-47b5-a99a-b03cf5a2164b"
