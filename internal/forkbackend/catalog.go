package forkbackend

// StarterTrackerCatalog is intentionally small. A name match describes a known service, never the contents of a connection.
func StarterTrackerCatalog() []Tracker {
	const tagSource = "https://developers.google.com/tag-platform/gtagjs"
	return []Tracker{
		{Domain: "google-analytics.com", Organization: "Google", Category: "analytics", Source: tagSource},
		{Domain: "analytics.google.com", Organization: "Google", Category: "analytics", Source: tagSource},
		{Domain: "www.googletagmanager.com", Organization: "Google", Category: "measurement and advertising tags", Source: tagSource},
		{Domain: "securepubads.g.doubleclick.net", Organization: "Google", Category: "advertising", Source: "https://developers.google.com/publisher-tag/guides/general-best-practices"},
	}
}
