package version

import "fmt"

const (
	// Upstream Xray-core baseline version.
	Major byte = 26
	Minor byte = 12
	Patch byte = 22

	// Independent Jray version (MAJOR.MINOR.PATCH).
	JrayMajor uint = 1
	JrayMinor uint = 0
	JrayPatch uint = 0
)

// String returns the upstream Xray-core baseline version string ("x.y.z").
func String() string {
	return fmt.Sprintf("%d.%d.%d", Major, Minor, Patch)
}

// UpstreamString returns the upstream Xray-core baseline version string ("x.y.z").
func UpstreamString() string {
	return String()
}

// JrayString returns the independent Jray version string ("x.y.z").
func JrayString() string {
	return fmt.Sprintf("%d.%d.%d", JrayMajor, JrayMinor, JrayPatch)
}
