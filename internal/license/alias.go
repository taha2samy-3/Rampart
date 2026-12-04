package license

import (
	"strings"
)

// aliases maps names that are not SPDX ids, as package metadata often gives them (Maven POMs, PyPI classifiers,
// npm), to the one SPDX id they name. A name is listed only when it cannot mean two licences: "GPL", "GPLv2", "LGPL",
// "BSD" and "BSD License" are left out because they do not say which version, or whether "only" or "or later".
// Keys are lower case with single spaces; the SPDX full names of the licences listed are included as written in
// the SPDX licence list.
var aliases = map[string]string{
	// Apache-2.0
	"apache 2":                                        "Apache-2.0",
	"apache 2.0":                                      "Apache-2.0",
	"apache-2":                                        "Apache-2.0",
	"apache2":                                         "Apache-2.0",
	"apache license 2.0":                              "Apache-2.0",
	"apache license, version 2.0":                     "Apache-2.0",
	"apache license version 2.0":                      "Apache-2.0",
	"apache software license 2.0":                     "Apache-2.0",
	"apache software license, version 2.0":            "Apache-2.0",
	"the apache software license, version 2.0":        "Apache-2.0",
	"the apache license, version 2.0":                 "Apache-2.0",
	"asl 2.0":                                         "Apache-2.0",
	"http://www.apache.org/licenses/license-2.0":      "Apache-2.0",
	"https://www.apache.org/licenses/license-2.0":     "Apache-2.0",
	"http://www.apache.org/licenses/license-2.0.txt":  "Apache-2.0",
	"https://www.apache.org/licenses/license-2.0.txt": "Apache-2.0",
	"http://www.apache.org/licenses/license-2.0.html": "Apache-2.0",
	// MIT
	"mit license":     "MIT",
	"the mit license": "MIT",
	// BSD with the clause count stated
	"bsd 2-clause":                                "BSD-2-Clause",
	"bsd 2-clause license":                        "BSD-2-Clause",
	"bsd-2":                                       "BSD-2-Clause",
	"simplified bsd license":                      "BSD-2-Clause",
	"the 2-clause bsd license":                    "BSD-2-Clause",
	"bsd 2-clause \"simplified\" license":         "BSD-2-Clause",
	"bsd 3-clause":                                "BSD-3-Clause",
	"bsd 3-clause license":                        "BSD-3-Clause",
	"bsd-3":                                       "BSD-3-Clause",
	"new bsd license":                             "BSD-3-Clause",
	"modified bsd license":                        "BSD-3-Clause",
	"the 3-clause bsd license":                    "BSD-3-Clause",
	"the new bsd license":                         "BSD-3-Clause",
	"bsd 3-clause \"new\" or \"revised\" license": "BSD-3-Clause",
	// Others by full name or a common short form that names one version
	"isc license":                                     "ISC",
	"mozilla public license 2.0":                      "MPL-2.0",
	"mozilla public license, version 2.0":             "MPL-2.0",
	"mpl 2.0":                                         "MPL-2.0",
	"mpl-2":                                           "MPL-2.0",
	"eclipse public license 1.0":                      "EPL-1.0",
	"eclipse public license - v 1.0":                  "EPL-1.0",
	"epl 1.0":                                         "EPL-1.0",
	"eclipse public license 2.0":                      "EPL-2.0",
	"eclipse public license - v 2.0":                  "EPL-2.0",
	"epl 2.0":                                         "EPL-2.0",
	"cc0":                                             "CC0-1.0",
	"cc0 1.0 universal":                               "CC0-1.0",
	"creative commons zero v1.0 universal":            "CC0-1.0",
	"the unlicense":                                   "Unlicense",
	"boost software license 1.0":                      "BSL-1.0",
	"boost software license - version 1.0":            "BSL-1.0",
	"zlib license":                                    "Zlib",
	"gnu general public license v2.0 only":            "GPL-2.0-only",
	"gnu general public license v2.0 or later":        "GPL-2.0-or-later",
	"gnu general public license v3.0 only":            "GPL-3.0-only",
	"gnu general public license v3.0 or later":        "GPL-3.0-or-later",
	"gnu lesser general public license v2.1 only":     "LGPL-2.1-only",
	"gnu lesser general public license v2.1 or later": "LGPL-2.1-or-later",
	"gnu lesser general public license v3.0 only":     "LGPL-3.0-only",
	"gnu lesser general public license v3.0 or later": "LGPL-3.0-or-later",
	"gnu affero general public license v3.0 only":     "AGPL-3.0-only",
	"gnu affero general public license v3.0 or later": "AGPL-3.0-or-later",
}

// opensource.org and spdx.org pages named after an SPDX id name that id.
var urlPrefixes = []string{
	"https://opensource.org/licenses/",
	"http://opensource.org/licenses/",
	"https://spdx.org/licenses/",
	"http://spdx.org/licenses/",
}

func aliasID(e string) (string, bool) {
	key := strings.ToLower(strings.Join(strings.Fields(e), " "))
	if id, ok := aliases[key]; ok {
		return id, true
	}
	for _, p := range urlPrefixes {
		if rest, ok := strings.CutPrefix(key, p); ok {
			rest = strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(rest, "/"), ".html"), ".php")
			if strings.ContainsAny(rest, "/?# ") {
				return "", false
			}
			if canon, ok := IsKnownID(rest); ok {
				return canon, true
			}
		}
	}
	return "", false
}
