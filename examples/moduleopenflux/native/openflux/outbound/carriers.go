package outbound

var carrierHostTable = map[string][]string{
	"yandex": {
		"docs.yandex.ru", "disk.yandex.ru", "yandex.ru",
	},
	"boards": {
		"boards.yandex.ru", "socket33.boards.yandex.ru",
	},
	"telemost": {
		"cloud-api.yandex.ru",
	},
	"mailru": {
		"cloud.mail.ru", "mail.ru",
	},
	"mts": {
		"my.mts-link.ru", "wsboard.mts-link.ru", "wsboard2.mts-link.ru", "mts-link.ru",
	},
	"cupsonline": {
		"interview.cups.online",
	},
	"avito": {
		"code.avito.ru",
	},
	"oneme": {
		"ws-api.oneme.ru", "oneme.ru",
	},
}

// carrierProbePaths is the page a carrier's key is checked against, for providers that answer
// their front page for every address and refuse only the page the carrier uses. A plain TCP/TLS
// check passes on an address the provider blocks, so the pool keeps calling such a key healthy and
// spreads work over exits that cannot carry it.
var carrierProbePaths = map[string]string{
	"cupsonline": "/live-coding/",
}

func (r *Router) LoadCarrierHosts() {
	for carrierType, hosts := range carrierHostTable {
		for _, host := range hosts {
			r.RegisterHost(carrierType, host)
		}
	}
}
