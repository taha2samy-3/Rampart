package normalize

import "strings"

// AdvisoryPurlBase is the package URL, without version, that advisories and components are looked up by. NuGet names have no case,
// and the advisories of one package write it in more than one way (Microsoft.NetCore.App and Microsoft.NETCore.App), so theirs is in
// small letters (D216).
func AdvisoryPurlBase(base string) string {
	if strings.HasPrefix(base, "pkg:nuget/") {
		return strings.ToLower(base)
	}
	return base
}
