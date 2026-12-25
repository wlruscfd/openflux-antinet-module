// SPDX-License-Identifier: GPL-3.0-or-later
//
// OpenFlux — helper протокол-модуля AntiNet. ВЕСЬ модульный код — в этом одном файле: точки входа
// (C-ABI на Android, argv на десктопе), протокол разговора с хостом, SOCKS5, protect/off-TUN,
// резолвер и маркер готовности дают КАНОНЫ `shared/*`, которые build.py инжектит перед сборкой.
//
// Модуль обязан определить РОВНО ДВЕ функции, и они обе ниже:
//
//	realMain(configContent, resolversPath, profileDir, protectPath string, listenFd int) int
//	moduleCall(verb, arg string) string
//
// Data-plane — порт клиентской половины https://github.com/p1neappleXpress/OpenFlux (GPL-3.0):
// SOCKS5 → netstack → сырые IPv4-пакеты → транспорт (Yandex Docs / MAX) → exit-node.
package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/p1neappleXpress/OpenFlux/nodetunnel"
	"github.com/p1neappleXpress/OpenFlux/transport"
	"github.com/p1neappleXpress/OpenFlux/transport/cupsonline"
	"github.com/p1neappleXpress/OpenFlux/transport/mailru"
	"github.com/p1neappleXpress/OpenFlux/transport/mts"
	"github.com/p1neappleXpress/OpenFlux/transport/oneme"
	"github.com/p1neappleXpress/OpenFlux/transport/registry"
	"github.com/p1neappleXpress/OpenFlux/transport/yandex"
	"github.com/p1neappleXpress/OpenFlux/utils"
)

// ── Ссылка ────────────────────────────────────────────────────────────────────────────────────
//
// Грамматика (апстрим, https://github.com/p1neappleXpress/OpenFlux):
//
//	openflux://yandex?url=<urlencoded адрес документа Яндекс.Документов>[#Имя]
//	openflux://oneme?token=<токен MAX>&uid=<id собеседника>[#Имя]
//
// Схема ОДНА (`openflux`), а транспорт — первый сегмент. Так сделано намеренно: `yandex://` и
// `oneme://` — слишком общие имена, чтобы занимать их в реестре схем хоста, а различать транспорты
// внутри своей схемы модулю ничего не стоит.
//
// У апстрима формата ссылки нет вовсе — он конфигурируется флагами CLI (`-transport`, `-url`,
// `-maxToken`, `-maxUid`), поэтому имена параметров взяты оттуда один в один.
//
// Плюс форма нашего форка (openflux-server, https://github.com/wlruscfd/openflux-server) — ссылка,
// которую выдаёт controlplane/админ-панель на созданный ключ (см. её buildDeepLink):
//
//	openflux://import?data=<base64url-JSON без паддинга>
//	JSON = {"name","mode":"key","control_url","key_token","doc_url","transport"}
//
// doc_url/transport лежат в самой ссылке (как и Android-приложение форка, этот модуль НЕ ходит на
// control_url за ними: такой запрос шёл бы на голый IP без маскировки транспорта, и сеть, уже
// блокирующая прямой доступ к нему, заблокирует и его). control_url/key_token принимаются, но не
// используются — у модуля нет своей проверки квоты ключа. Публикуется параллельно апстримной форме
// и не заменяет её: они разбираются одним декодером (parseOpenFluxLink), различаясь только первым
// сегментом (`import` вместо имени транспорта).
const (
	linkScheme          = "openflux"
	linkHostImport      = "import" // openflux://import?data=... — см. decodeImportLink
	transportYandex     = "yandex"
	transportOneMe      = "oneme"
	transportVolga      = "volga"
	transportMailru     = "mailru"
	transportBoards     = "boards"
	transportMTS        = "mts"
	transportTelemost   = "telemost"
	transportCups       = "cupsonline"
	transportKtalk      = "ktalk"
	transportDion       = "dion"
	transportScript     = "script"
	transportBitrix     = "bitrix"
	transportPruffme    = "pruffme"
	transportBitrixCall = "bitrix-call"
	transportMulti      = "yandex_multistream"
	defaultDialSec      = 15
	defaultKeepSec      = 10
	readyWaitBudget     = 90 * time.Second // см. waitTransportUp
	transportUpPoll     = 200 * time.Millisecond
	dnsQueryFamilyV4    = 4
)

// ── Локализация текста для юзера (MODULE_API §2.9) ────────────────────────────────────────────
//
// Граница проходит по ПРИЁМНИКУ, а не по маркеру: текст ПОСЛЕ тега в `PROGRESS|`/`LOG|` юзер видит
// тостом и на экране «Логи», значит он обязан быть на языке AntiNet (`APP_LANG` из конфига). Сами
// теги, таймстамп-префикс, `detail` у `STATUS|` и весь `log.Printf` остаются ASCII/английскими:
// первые разбирает хост, вторые читает разработчик грепом.
type ofStrings struct {
	badLinkFmt              string // %v — ошибка разбора
	openingTransportFmt     string // %s — имя транспорта
	transportStartFailedFmt string // %v — ошибка
	transportNotUpFmt       string // %s — бюджет ожидания
	socksListenFailedFmt    string // %v — ошибка
	writeReadyFailedFmt     string // %v — ошибка
	socksUpFmt              string // %d — порт
	// По строке на ПРИЧИНУ события хоста (MODULE_API §2.8). Раздельно, а не один текст с
	// подстановкой: юзер читает их в общем логе, и «сменилась сеть» на месте «проба не прошла»
	// — не стилистика, а неверный факт (ровно это и печаталось, пока причина была одна).
	handoverLog             string
	netLostLog              string
	netBackLog              string
	stallLog                string
	dnsUpdatedFmt           string // %d — сколько резолверов прислал хост
	attemptFailedFmt        string // %s попытка, %s причина, %s текст, %s пауза (сек)
	attemptFailedPlainFmt   string // %s — исходная строка события
	transportUpFmt          string // %s — номер попытки
	captchaWindowTitle      string
	captchaWindowText       string
	captchaNoHostSupportFmt string // %s — что объявил хост
	manualCookiesFmt        string // %d — сколько cookie из настройки
	captchaOpenedFmt        string // %s — что объявил хост
	captchaAnsweredFmt      string // %d cookie, %s откуда
	captchaClosedLog        string
	captchaNoCookiesLog     string
	captchaGotCookiesLog    string
}

var ofStringsRU = ofStrings{
	badLinkFmt:              "OpenFlux: неверная ссылка: %v",
	openingTransportFmt:     "OpenFlux: открываю транспорт %s",
	transportStartFailedFmt: "OpenFlux: транспорт не стартовал: %v",
	transportNotUpFmt:       "OpenFlux: транспорт не поднялся за %s — выходим, чтобы хост перезапустил",
	socksListenFailedFmt:    "OpenFlux: не удалось взять SOCKS-листенер: %v",
	writeReadyFailedFmt:     "OpenFlux: не удалось записать маркер готовности: %v — выходим, чтобы хост перезапустил",
	socksUpFmt:              "OpenFlux: SOCKS5 поднят на 127.0.0.1:%d",
	handoverLog:             "хендовер: сменилась сеть — переустанавливаю транспорт, туннель не пересобираем",
	netLostLog:              "сети нет — жду её возвращения, попытки подъёма приостановлены",
	netBackLog:              "сеть вернулась — переустанавливаю транспорт немедленно",
	stallLog:                "хост не дождался ответа через туннель — передозваниваюсь (сеть не менялась)",
	dnsUpdatedFmt:           "сеть сменилась — беру её DNS (%d шт.) вместо прежних",
	attemptFailedFmt:        "OpenFlux: попытка %s не удалась, причина %s (%s), следующая через %sс",
	attemptFailedPlainFmt:   "OpenFlux: попытка соединения не удалась: %s",
	transportUpFmt:          "OpenFlux: транспорт поднят (попытка %s)",
	captchaWindowTitle:      "Проверка Яндекса",
	captchaWindowText:       "Пройдите проверку в этом окне — оно закроется само, когда проверка будет пройдена.",
	captchaNoHostSupportFmt: "OpenFlux: хост не объявил ни webview.cookies, ни webview.bridge (объявлено: %s) — окно проверки не сможет вернуть cookie, обновите AntiNet",
	manualCookiesFmt:        "OpenFlux: подаю транспорту cookie из настройки (%d шт.)",
	captchaOpenedFmt:        "OpenFlux: открываю окно проверки (хост объявил: %s)",
	captchaAnsweredFmt:      "OpenFlux: окно проверки ответило: cookie %d (%s)",
	captchaClosedLog:        "OpenFlux: окно проверки закрыто без результата",
	captchaNoCookiesLog:     "OpenFlux: окно проверки не вернуло cookie — хост не отдал их ответом, обновите AntiNet",
	captchaGotCookiesLog:    "OpenFlux: cookie из окна проверки получены, переподключаю транспорт",
}

var ofStringsEN = ofStrings{
	badLinkFmt:              "OpenFlux: bad link: %v",
	openingTransportFmt:     "OpenFlux: opening %s transport",
	transportStartFailedFmt: "OpenFlux: transport start failed: %v",
	transportNotUpFmt:       "OpenFlux: transport did not come up within %s - exiting so the host can restart",
	socksListenFailedFmt:    "OpenFlux: SOCKS listener failed: %v",
	writeReadyFailedFmt:     "OpenFlux: failed to mark readiness: %v - exiting so the host can restart",
	socksUpFmt:              "OpenFlux: SOCKS5 up on 127.0.0.1:%d",
	handoverLog:             "handover: network changed, re-establishing the transport (tunnel is kept)",
	netLostLog:              "no network - waiting for it to come back, start-up attempts paused",
	netBackLog:              "network is back - re-establishing the transport right away",
	stallLog:                "the host saw no answer through the tunnel - re-dialing (network unchanged)",
	dnsUpdatedFmt:           "network changed - switching to its DNS servers (%d)",
	attemptFailedFmt:        "OpenFlux: attempt %s failed, reason %s (%s), next in %ss",
	attemptFailedPlainFmt:   "OpenFlux: connection attempt failed: %s",
	transportUpFmt:          "OpenFlux: transport is up (attempt %s)",
	captchaWindowTitle:      "Yandex check",
	captchaWindowText:       "Pass the check in this window - it closes by itself once the check is passed.",
	captchaNoHostSupportFmt: "OpenFlux: the host declares neither webview.cookies nor webview.bridge (declared: %s) - the check window cannot return cookies, update AntiNet",
	manualCookiesFmt:        "OpenFlux: handing the transport the cookies from the setting (%d)",
	captchaOpenedFmt:        "OpenFlux: opening the check window (host declared: %s)",
	captchaAnsweredFmt:      "OpenFlux: the check window answered: %d cookies (%s)",
	captchaClosedLog:        "OpenFlux: the check window was closed without a result",
	captchaNoCookiesLog:     "OpenFlux: the check window returned no cookies - the host did not hand them back, update AntiNet",
	captchaGotCookiesLog:    "OpenFlux: cookies from the check window received, reconnecting the transport",
}

var ofText = ofStringsEN

// ofStringsFor — APP_LANG "ru" → русский стол, всё остальное (в т.ч. пусто/неизвестно) → английский.
// Правило выбора — канонное (`stringsForLang`, shared/hostproto): трактовка `APP_LANG`
// принадлежит хосту, а модулю — только СОДЕРЖИМОЕ таблиц.
func ofStringsFor(lang string) ofStrings {
	return stringsForLang(lang, ofStringsRU, ofStringsEN)
}

// openFluxLink — разобранная ссылка. Поля повторяют флаги апстрима, чтобы сверка «что приехало»
// сводилась к чтению одной структуры.
type openFluxLink struct {
	Transport string   // yandex | volga | mailru | boards | mts | yandex_multistream | oneme
	URL       string   // doc-транспорты: адрес документа/доски
	URLs      []string // yandex_multistream: адреса документов, по одному на поток
	Token     string   // oneme: токен MAX
	UID       int64    // oneme: id собеседника (exit-node)
	KeyToken  string   // токен ключа controlplane: из него выводятся ключи E2E
	E2E       bool     // сквозное шифрование: exit-node ждёт его, если ключ создан с e2e
	Name      string   // фрагмент ссылки — имя для карточки конфига
}

func isDocTransport(name string) bool {
	switch name {
	case transportYandex, transportVolga, transportMailru, transportBoards, transportMTS, transportTelemost, transportCups, transportKtalk, transportDion:
		return true
	}
	return false
}

func isScriptTransport(name string) bool {
	switch name {
	case transportScript, transportBitrix, transportPruffme, transportBitrixCall:
		return true
	}
	return false
}

func isURLTransport(name string) bool {
	return isDocTransport(name) || isScriptTransport(name)
}

func parseBoolParam(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func nonEmptyTrimmed(in []string) []string {
	var out []string
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// parseOpenFluxLink — ЕДИНЫЙ декодер ссылки: его зовут и коннект-путь, и `summarize`, и
// `normalize`. Второго парсера у модуля быть не должно — разойдутся на первой же правке
// грамматики, и карточка начнёт показывать не тот сервер, к которому идёт подключение.
func parseOpenFluxLink(raw string) (openFluxLink, error) {
	var l openFluxLink
	s := strings.TrimSpace(raw)
	if s == "" {
		return l, fmt.Errorf("empty link")
	}
	u, err := url.Parse(s)
	if err != nil {
		return l, fmt.Errorf("parse %q: %w", s, err)
	}
	if !strings.EqualFold(u.Scheme, linkScheme) {
		return l, fmt.Errorf("not an %s:// link", linkScheme)
	}

	host := strings.ToLower(strings.TrimSpace(u.Host))
	l.Name = strings.TrimSpace(u.Fragment)
	q := u.Query()

	if host == linkHostImport {
		imported, derr := decodeImportLink(q)
		if derr != nil {
			return l, derr
		}
		if imported.Name == "" {
			imported.Name = l.Name
		}
		return imported, nil
	}

	if host == "multistream" {
		host = transportMulti
	}
	l.Transport = host
	l.KeyToken = strings.TrimSpace(q.Get("key"))
	l.E2E = parseBoolParam(q.Get("e2e"))
	switch {
	case isURLTransport(l.Transport):
		l.URL = strings.TrimSpace(q.Get("url"))
		if l.URL == "" {
			return l, fmt.Errorf("%s: missing url=", l.Transport)
		}
	case l.Transport == transportMulti:
		l.URLs = nonEmptyTrimmed(q["url"])
		if len(l.URLs) < 2 {
			return l, fmt.Errorf("%s: needs at least two url= parameters", transportMulti)
		}
		l.URL = l.URLs[0]
	case l.Transport == transportOneMe:
		l.Token = strings.TrimSpace(q.Get("token"))
		if l.Token == "" {
			return l, fmt.Errorf("%s: missing token=", transportOneMe)
		}
		uid, cerr := strconv.ParseInt(strings.TrimSpace(q.Get("uid")), 10, 64)
		if cerr != nil || uid == 0 {
			return l, fmt.Errorf("%s: missing or malformed uid=", transportOneMe)
		}
		l.UID = uid
	default:
		return l, fmt.Errorf("unknown transport %q (want %s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s)", l.Transport,
			transportYandex, transportVolga, transportMailru, transportBoards, transportMTS, transportTelemost, transportCups, transportKtalk, transportDion, transportBitrix, transportPruffme, transportBitrixCall, transportMulti, transportOneMe)
	}
	return l, nil
}

// decodeImportLink разбирает deep-link controlplane (openflux://import?data=<base64url JSON>, см.
// controlplane/internal/api/deeplink.go) целиком, включая key_token и e2e_encryption: без них
// exit-node, ждущий шифрованный поток, получал бы от модуля открытый — туннель поднимался, а трафик
// не шёл. На control_url модуль не ходит: запрос на голый IP летел бы без маскировки транспорта.
func decodeImportLink(q url.Values) (openFluxLink, error) {
	var l openFluxLink
	raw, derr := base64.RawURLEncoding.DecodeString(q.Get("data"))
	if derr != nil {
		return l, fmt.Errorf("import: bad data= (%w)", derr)
	}
	var m map[string]any
	if jerr := json.Unmarshal(raw, &m); jerr != nil {
		return l, fmt.Errorf("import: data= is not JSON (%w)", jerr)
	}
	str := func(k string) string {
		v, _ := m[k].(string)
		return strings.TrimSpace(v)
	}

	l.Transport = strings.ToLower(str("transport"))
	if l.Transport == "" {
		l.Transport = transportYandex
	}
	l.Name = str("name")
	l.KeyToken = str("key_token")
	l.E2E, _ = m["e2e_encryption"].(bool)

	switch {
	case isURLTransport(l.Transport):
		l.URL = str("doc_url")
		if l.URL == "" {
			return l, fmt.Errorf("import: missing doc_url")
		}
	case l.Transport == transportMulti:
		if list, ok := m["doc_urls"].([]any); ok {
			for _, v := range list {
				s, _ := v.(string)
				l.URLs = append(l.URLs, s)
			}
		}
		l.URLs = nonEmptyTrimmed(l.URLs)
		if len(l.URLs) < 2 {
			return l, fmt.Errorf("import: %s needs at least two doc_urls", transportMulti)
		}
		l.URL = l.URLs[0]
	default:
		return l, fmt.Errorf("import: unsupported transport %q", l.Transport)
	}
	return l, nil
}

// server — что показать в карточке конфига как «сервер». Для yandex это хост документа, для
// oneme — сигнальный хост MAX плюс id собеседника: два конфига одного транспорта обязаны
// РАЗЛИЧАТЬСЯ в списке, иначе карточка врёт.
func (l openFluxLink) server() string {
	if l.Transport == transportOneMe {
		return "max.ru:" + strconv.FormatInt(l.UID, 10)
	}
	host := l.URL
	if u, err := url.Parse(l.URL); err == nil && u.Host != "" {
		host = u.Host
	}
	if n := len(l.URLs); n > 1 {
		return fmt.Sprintf("%s (+%d)", host, n-1)
	}
	return host
}

func shortHash(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:8])
}

// accountID — канал на стороне сервера, который занимает ссылка: тот же документ (или тот же
// собеседник MAX) — одна «учётка», и хост не держит двух живых сессий на неё, то есть пинг не
// ломает уже подключённый канал (MODULE_API §2.2).
func (l openFluxLink) accountID() string {
	if l.Transport == transportOneMe {
		return shortHash(l.Transport, strconv.FormatInt(l.UID, 10))
	}
	urls := l.URLs
	if len(urls) == 0 {
		urls = []string{l.URL}
	}
	return shortHash(append([]string{l.Transport}, urls...)...)
}

// sessionID — отпечаток всего, чем helper пользуется из ссылки: ссылки с равным отпечатком работают
// одинаково (различаются только именем), и одна живая сессия обслуживает обе. Хешируется, чтобы
// токен ключа не попал в журналы хоста.
func (l openFluxLink) sessionID() string {
	return shortHash(l.accountID(), l.Token, l.KeyToken, strconv.FormatBool(l.E2E))
}

// displayName — имя для карточки: фрагмент ссылки, иначе — осмысленный дефолт по транспорту.
func (l openFluxLink) displayName() string {
	if l.Name != "" {
		return l.Name
	}
	if l.Transport == transportOneMe {
		return "OpenFlux MAX"
	}
	if l.Transport == transportMulti {
		return "OpenFlux Multistream"
	}
	return "OpenFlux " + strings.ToUpper(l.Transport[:1]) + l.Transport[1:]
}

// normalizeOpenFlux — НЕ-link формы (JSON / base64-JSON) → канонический openflux://-link
// (MODULE_API §2.6). Уже link / чужой формат → "". Ключи JSON — те же, что параметры ссылки.
func normalizeOpenFlux(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || strings.HasPrefix(strings.ToLower(s), linkScheme+"://") {
		return ""
	}
	if !strings.HasPrefix(s, "{") {
		return "" // base64-обёртку не принимаем: у формата нет собственного признака, и любой
		// base64-текст соседнего модуля мы бы «узнали» как свой.
	}
	var m map[string]any
	if json.Unmarshal([]byte(s), &m) != nil {
		return ""
	}
	str := func(k string) string {
		v, _ := m[k].(string)
		return strings.TrimSpace(v)
	}
	tr := strings.ToLower(str("transport"))
	q := url.Values{}
	switch {
	case isURLTransport(tr):
		docURL := str("url")
		if docURL == "" {
			docURL = str("doc_url")
		}
		if docURL == "" {
			return ""
		}
		q.Set("url", docURL)
		if key := str("key_token"); key != "" {
			q.Set("key", key)
			if e2e, _ := m["e2e_encryption"].(bool); e2e {
				q.Set("e2e", "1")
			}
		}
	case tr == transportOneMe:
		uid := str("uid")
		if uid == "" {
			if f, ok := m["uid"].(float64); ok {
				uid = strconv.FormatInt(int64(f), 10)
			}
		}
		if str("token") == "" || uid == "" {
			return ""
		}
		q.Set("token", str("token"))
		q.Set("uid", uid)
	default:
		return ""
	}
	link := linkScheme + "://" + tr + "?" + q.Encode()
	if n := str("name"); n != "" {
		link += "#" + url.PathEscape(n)
	}
	return link
}

// moduleCall — parse-only сабкоманды (MODULE_API §2.2). Канон `shared/entry` зовёт её из argv на
// десктопе и из `antinet_module_call` в Android-слоте — тело одно.
// `canping` не объявлен: `pingNeedsConsent` в дескрипторе нет, интерактива у модуля тоже, и хост
// эту сабкоманду не спрашивает.
func moduleCall(verb, arg string) string {
	switch verb {
	case "summarize":
		l, err := parseOpenFluxLink(arg)
		if err != nil {
			return "\n" // чужая схема/битая ссылка — две пустые строки, хост оставит плейсхолдер
		}
		return l.displayName() + "\n" + l.server() + "\n" + l.sessionID() + "\n" + l.accountID()
	case "normalize":
		return normalizeOpenFlux(arg)
	}
	return ""
}

// ── Тело модуля ───────────────────────────────────────────────────────────────────────────────

func realMain(configContent, resolversPath, profileDir, protectPath string, listenFd int) int {
	_ = resolversPath // OpenFlux не использует: его транспорт настраивается ссылкой целиком

	// Канал событий хоста — САМЫМ ПЕРВЫМ (десктоп: построчный stdin; Android-слот: no-op, там хост
	// зовёт antinet_module_event напрямую). Канон shared/lifecycle.
	startHostEventReader()
	dieWithParent()
	protectFromOomKill()
	log.SetFlags(log.Ltime | log.Lmicroseconds)

	cfg := parseConfig(configContent)
	s := ofStringsFor(cfg["APP_LANG"])
	ofText = s
	hostFeaturesRaw = cfg["HOST_FEATURES"]
	log.Printf("host features: %q", hostFeaturesRaw) // §2.9: текст для юзера — на языке AntiNet
	port, _ := strconv.Atoi(cfg["LISTEN_PORT"])      // 0 = эфемерный (ядро выберет)
	user := cfg["SOCKS_USER"]
	pass := cfg["SOCKS_PASS"]

	// Разбор булевой настройки — канонный (`parseBoolSetting`, shared/hostproto): сравнение с
	// одним литералом здесь молча давало бы `false` на любом другом написании.
	if parseBoolSetting(cfg["SETTING_debugLog"]) {
		utils.EnableDebug() // апстримный `-debug`: подробный лог транспорта и туннеля
	}

	link, err := parseOpenFluxLink(cfg["LINK"])
	if err != nil {
		// Причина неподъёма обязана уйти хосту ЯВНО (`LOG|` виден юзеру, `STATUS|` — вход решения
		// хоста), иначе наружу пойдёт только «модуль не запустился».
		emitLog(s.badLinkFmt, err)
		emitStatus(statusFatal, "bad link")
		log.Fatalf("parse LINK: %v", err)
	}

	dialTimeout := settingDuration(cfg, "SETTING_dialTimeoutSec", defaultDialSec)
	keepAlive := settingDuration(cfg, "SETTING_keepAliveSec", defaultKeepSec)

	// Резолвер SOCKS5 CONNECT-таргетов — канон shared/dns: protected off-tunnel, TTL-кэш,
	// single-flight. Домены, приходящие в SOCKS5 CONNECT, резолвятся ИМ: туннель OpenFlux несёт
	// ТОЛЬКО TCP (см. ниже), резолвить внутри него нечего.
	resolver := newProtectedResolver(cfg["DNS_SERVERS"], protectPath)

	// ДОЗВОН самого транспорта (документ Яндекса / сигнальный хост MAX) — глобально, package-level
	// (transport/protect.go, дословная копия openflux-server): вендорный код внутри yandex.go/oneme
	// не принимает dial параметром конструктора, а зовёт transport.ProtectedDialer() сам.
	// protectFdFunc — канон shared/protect. РЕЗОЛВ через этот глобал больше не идёт: им занят
	// канон (ниже), которому protect приходит явным параметром.
	transport.SetProtector(func(fd int) bool { return protectFdFunc(protectPath)(int32(fd)) })
	// Bootstrap-резолверу транспорта отдаются ФИЗИЧЕСКИЕ DNS хоста: свои хосты (docs.yandex.ru
	// и т.п.) он иначе резолвил бы через захардкоженные публичные серверы transport/protect.go,
	// недостижимые в сетях, где провайдер отдаёт только свой резолвер.
	//
	// ⛔ Список серверов разбирает ОДИН парсер — канонный (`newProtectedResolver` выше), и
	// владеет им резолвер. Bootstrap получает ЕГО снимок, а не второй разбор той же строки:
	// две грамматики одного формата успели разойтись (свой разбор не приводил голый IP к
	// `ip:53`), и ровно так же разъезжались бы дальше на каждой правке. Та же форма — в
	// обработчике `dns=` ниже: один writer, один снимок обоим потребителям.
	transport.SetBootstrapDNSServers(resolver.currentServers())
	// Резолвер для ВСЕГО остального кода модуля (вендорный `yandex.go`/`oneme` резолвит через
	// `net.DefaultResolver`) — канонная прокладка shared/dns, а не своя копия в transport/.
	// Провайдером идёт `transport.BootstrapDNSServers`: список остаётся ЖИВЫМ, поэтому `dns=`
	// доезжает и сюда, не пересоздавая резолвер.
	//
	// Что сведение поменяло против прежней `transport.ProtectedResolver()`: protect берётся явным
	// параметром (`protectPath`), а не через package-level `protectFD` — форма, которую контракт
	// требует предпочитать (MODULE_API §4, там же разобран случай, когда такой глобал остался
	// незаполненным и давал SIGSEGV); появился повтор по TCP, если UDP до резолвера не доходит;
	// бюджет дозвона стал канонным `dnsQueryTimeout` вместо 30с общего диалерного — тридцать
	// секунд на КАЖДЫЙ недостижимый резолвер и есть та пауза, которой оборачивалась смена сети.
	net.DefaultResolver = protectedNetResolver(transport.BootstrapDNSServers, protectPath)

	tcfg := transport.DefaultConfig()
	if keepAlive > 0 {
		tcfg.KeepAliveInterval = keepAlive
	}

	mode := parseCaptchaMode(cfg["SETTING_captchaMode"])
	built, err := buildTransport(link, tcfg, mode, profileDir)
	if err != nil {
		emitLog(s.badLinkFmt, err)
		emitStatus(statusFatal, "bad link")
		log.Fatalf("build transport: %v", err)
	}
	trans, hoTransport := built.trans, built.handover
	attachCaptchaSolver(trans, built.cookies, profileDir, mode)

	emitProgress(s.openingTransportFmt, link.Transport)
	if err := trans.Start(); err != nil {
		emitLog(s.transportStartFailedFmt, err)
		emitStatus(statusFatal, "transport start failed")
		log.Fatalf("transport start: %v", err)
	}
	if n := applyManualCookies(cfg["SETTING_manualCookies"], built.cookies); n > 0 {
		emitLog(s.manualCookiesFmt, n)
	}

	// Хендовер: дескриптор объявляет `handoverMode: "signal"` + `hostEvents` (все четыре причины,
	// §2.8) — хост НЕ убивает helper на смене сети, а шлёт событие в живой процесс. Реакция —
	// `Handover()`, который с синхронизации форка делегирует в ForceReconnect: рвёт живую сессию
	// ИЛИ обрывает ожидание backoff между попытками (то, чего старая версия не умела: "netback"
	// после реального обрыва ждал весь накопленный backoff впустую). read-петля/keepalive
	// переподключаются сами, SOCKS5-листенер и принятые соединения переживают паузу.
	//
	// Обработчик ставится ДО ожидания транспорта, а не после старта SOCKS5: пока его нет, канон
	// подтверждает событие (`EVENT_ACK` на любое) и молча выбрасывает — хост считает
	// доставленным, модуль не узнаёт ничего. А `netlost` во время ожидания подъёма — тот
	// единственный случай, ради которого причина и заведена (см. waitTransportUp/netDown).
	// Транспорт к этому моменту уже `Start()`нут, поэтому `Handover()` законен.
	setHostEventHandler(func(event string) {
		// ⛔ DNS-СЕРВЕРА ОБНОВЛЯЮТСЯ ОТДЕЛЬНЫМ СОБЫТИЕМ, А НЕ ВНУТРИ handover'а.
		//
		// `DNS_SERVERS` приходит с конфигом РОВНО ОДИН раз — при запуске процесса, и описывает
		// сеть, активную в тот момент. После смены сети прежние резолверы недостижимы: запрос
		// уходит и не возвращается, SOCKS5 CONNECT отвечает `0x04 host unreachable`, а транспорт
		// при этом ЖИВ — поэтому ни `handover`, ни `ForceReconnect` этого не лечат. Замер на
		// устройстве 2026-09-17: процесс прожил ~12 часов через несколько смен сети, все резолвы
		// били в DNS первой сети (`dns: read 8.8.4.4:53 … i/o timeout`), связь возвращал только
		// ручной перезапуск модуля — он же и переподставлял `DNS_SERVERS`.
		//
		// Событие приходит ПЕРЕД `handover`/`netback`, чтобы переподключение транспорта уже
		// резолвило свой хост актуальными серверами. Применяется к ОБОИМ потребителям списка:
		// резолверу SOCKS5-таргетов и bootstrap-резолверу самого транспорта — оба питались одним
		// и тем же `DNS_SERVERS`, и обновить один из них значило бы оставить вторую половину
		// отказа на месте.
		//
		// ⛔ Применённый список берётся У РЕЗОЛВЕРА, а не разбирается повторно из события.
		// `SetServers` отвергает вход, из которого не вышло ни одного сервера (оставляет
		// прежний), а `SetBootstrapDNSServers` на пустом списке ВОЗВРАЩАЕТ ДЕФОЛТНЫЕ публичные
		// резолверы — на мусорном `dns=` два потребителя разъехались бы: SOCKS5 остался бы на
		// рабочих серверах, транспорт ушёл бы на публичные. Снимок делается ОДИН и идёт и в
		// bootstrap, и в лог, поэтому число в логе — фактически применённое, а не присланное.
		//
		// Сам резолвер SOCKS5-таргетов обновляет КАНОН (`newProtectedResolver` подписан на список
		// хоста), и к этой строке `currentServers` уже актуален. Здесь остаётся ВТОРОЙ потребитель
		// того же списка — bootstrap транспорта, про который канон не знает и знать не может: он
		// живёт в вендорном `transport/`.
		if _, ok := parseDNSEvent(event); ok {
			applied := resolver.currentServers()
			transport.SetBootstrapDNSServers(applied)
			emitLog(s.dnsUpdatedFmt, len(applied))
			return
		}
		switch event {
		case "handover":
			// Сеть РЕАЛЬНО сменилась: старые сокеты привязаны к ушедшей сети, их надо бросить.
			emitLog(s.handoverLog)
			netDown.Store(false)
			hoTransport.Handover()
		case "netback":
			// Сеть вернулась — пробуем НЕМЕДЛЕННО, не досиживая свой backoff (ForceReconnect
			// обрывает и ожидание, если сессии сейчас нет).
			emitLog(s.netBackLog)
			netDown.Store(false)
			hoTransport.Handover()
		case "netlost":
			// Сети нет. Рвать соединение незачем (его уже нет), а вот жечь бюджет подъёма и
			// умирать «транспорт не поднялся» — вредно: рестарт упрётся в то же самое.
			emitLog(s.netLostLog)
			netDown.Store(true)
		case "stall":
			// Проба хоста не прошла, но сеть НЕ менялась: передозваниваемся, ничего не заявляя
			// про смену сети (прежде на этот повод приходил `handover`, и модуль печатал юзеру
			// «сменилась сеть» — неправду).
			emitLog(s.stallLog)
			hoTransport.Handover()
		}
	})

	// Ждём, пока транспорт реально встанет, и ТОЛЬКО потом отмечаем готовность: маркер `ready`
	// означает «через меня можно ходить», а не «процесс жив». Отметить раньше — значит отдать
	// хосту зелёный свет на сессию, которой ещё нет, и получить обрывы вместо честного ожидания
	// (хост готов ждать до своего READY_TIMEOUT ~95с, см. §2.10).
	if !waitTransportUp(trans) {
		// Чистый выход, а не зомби (§2.3 п.7): хост поднимет нас заново своим death-watchdog'ом
		// сразу, тогда как висящий без маркера процесс он будет ждать до конца бюджета впустую.
		emitLog(s.transportNotUpFmt, readyWaitBudget)
		emitStatus(statusFatal, "transport did not come up")
		log.Fatalf("transport did not come up within %s", readyWaitBudget)
	}

	tun := nodetunnel.NewTCPTunnel(trans, false)
	tun.TuneFor(link.Transport)

	ln, err := openListener(port, listenFd)
	if err != nil {
		emitLog(s.socksListenFailedFmt, err)
		emitStatus(statusFatal, "socks listen failed")
		log.Fatalf("listen 127.0.0.1:%d: %v", port, err)
	}
	actualPort := ln.Addr().(*net.TCPAddr).Port

	sessionReady.Store(true)
	if err := writeReady(profileDir, actualPort); err != nil {
		emitLog(s.writeReadyFailedFmt, err)
		emitStatus(statusFatal, "write ready marker failed")
		log.Fatalf("write ready marker: %v", err)
	}
	emitProgress(s.socksUpFmt, actualPort)
	emitStatus(statusOK, "")
	log.Printf("openflux helper: SOCKS5 on 127.0.0.1:%d transport=%s", actualPort, link.Transport)

	// Accept-петля — канон shared/socks5.
	serveSocksListener(ln, func(c net.Conn) {
		handleConn(c, user, pass, tun, resolver, dialTimeout)
	})
	return 0
}

// builtTransport — собранный по ссылке транспорт плюс те его грани, которые модулю нужны отдельно:
// хендовер и приём cookie из окна проверки. Обёртки (шифрование, батчинг) эти методы не поднимают,
// поэтому брать их с обёртки нельзя — проверка типа молча дала бы false.
type builtTransport struct {
	trans    transport.Transport
	handover handoverer
	cookies  transport.CookieProvider
}

type reconnectHandover struct{ t transport.Transport }

func (r reconnectHandover) Handover() { transport.ForceReconnect(r.t) }

// buildTransport повторяет сборку клиента openflux-server (mobile.buildTransport): способ упаковки
// и шифрования обязан совпасть с тем, что ждёт exit-node для этого ключа, иначе транспорт поднимется,
// а кадры друг друга стороны разобрать не смогут.
func buildTransport(link openFluxLink, tcfg transport.TransportConfig, mode captchaMode, profileDir string) (builtTransport, error) {
	e2e := link.E2E && link.KeyToken != ""
	wrapGeneric := func(inner transport.Transport) transport.Transport {
		if e2e {
			inner = transport.NewTokenEncryptedTransport(inner, link.KeyToken, false)
		}
		return transport.NewCompressedTransport(inner)
	}
	newYandexDoc := func(docURL string, streamIdx int) *yandex.YandexDocsTransport {
		yt := yandex.NewYandexDocsTransport(docURL, tcfg)
		// Без явного режима поле пустое, а пустое — это Off: транспорт отдаёт errCaptchaBlocked, не
		// пробуя решить, и модуль не поднимается никогда.
		yt.SetCaptchaSolveMode(captchaSolveModeFor(mode))
		switch {
		case !e2e:
			yt.EnableSelfCompression()
		case streamIdx >= 0:
			yt.EnableEncryptedSelfCompressionForStream(link.KeyToken, false, streamIdx)
		default:
			yt.EnableEncryptedSelfCompression(link.KeyToken, false)
		}
		return yt
	}

	switch link.Transport {
	case transportYandex:
		yt := newYandexDoc(link.URL, -1)
		return builtTransport{trans: yt, handover: yt, cookies: yt}, nil
	case transportMulti:
		streams := make([]transport.Transport, len(link.URLs))
		for i, docURL := range link.URLs {
			streams[i] = newYandexDoc(docURL, i)
		}
		ms := transport.NewMultiStreamTransport(streams)
		return builtTransport{trans: ms, handover: reconnectHandover{ms}, cookies: ms}, nil
	case transportVolga:
		vt := yandex.NewYandexVolgaTransport(link.URL, tcfg)
		return builtTransport{trans: wrapGeneric(vt), handover: reconnectHandover{vt}}, nil
	case transportBoards:
		bt := yandex.NewBoardsTransport(link.URL, tcfg)
		bt.SetCaptchaSolveMode(captchaSolveModeFor(mode))
		var inner transport.Transport = bt
		if e2e {
			inner = transport.NewTokenEncryptedTransport(inner, link.KeyToken, false)
		}
		return builtTransport{trans: yandex.NewBoardsBatched(inner), handover: reconnectHandover{bt}, cookies: bt}, nil
	case transportMailru:
		mt := mailru.NewMailruDocsTransport(link.URL, tcfg)
		return builtTransport{trans: wrapGeneric(mt), handover: reconnectHandover{mt}}, nil
	case transportMTS:
		st := mts.NewTransport(link.URL, tcfg)
		return builtTransport{trans: wrapGeneric(st), handover: reconnectHandover{st}}, nil
	case transportTelemost:
		tt := yandex.NewTelemostBatched(link.URL, false, tcfg)
		return builtTransport{trans: tt, handover: reconnectHandover{tt}}, nil
	case transportCups:
		ct := cupsonline.NewCupsonlineTransport(link.URL, tcfg, true)
		return builtTransport{trans: transport.NewBatchedTransport(ct), handover: reconnectHandover{ct}}, nil
	case transportOneMe:
		ot := oneme.NewOneMeTransport(false, link.Token, link.UID, tcfg)
		return builtTransport{trans: wrapGeneric(ot), handover: ot}, nil
	case transportKtalk:
		if link.E2E {
			return builtTransport{}, fmt.Errorf("%s does not support e2e_encryption", link.Transport)
		}
		room := strings.TrimSpace(link.URL)
		if room == "" {
			return builtTransport{}, fmt.Errorf("%s: doc_url is required", link.Transport)
		}
		tr, err := registry.NewBatchedConference(link.Transport, room, registry.Options{Base: tcfg})
		if err != nil {
			return builtTransport{}, err
		}
		return builtTransport{trans: tr, handover: reconnectHandover{tr}}, nil
	case transportDion:
		if link.E2E {
			return builtTransport{}, fmt.Errorf("dion does not support e2e_encryption")
		}
		room := strings.TrimSpace(link.URL)
		if room == "" {
			return builtTransport{}, fmt.Errorf("dion: doc_url is required")
		}
		inner, err := registry.New("dion", room, nil, registry.Options{Base: tcfg})
		if err != nil {
			return builtTransport{}, err
		}
		tr := transport.NewBatchedTransport(inner)
		return builtTransport{trans: tr, handover: reconnectHandover{inner}}, nil
	case transportScript, transportBitrix, transportPruffme, transportBitrixCall:
		// script transports (bitrix, pruffme, bitrix-call and friends): the binary carries no native
		// code for them - the signed package comes from the transports catalog and
		// the goja engine inside transport/script runs it.
		if link.E2E {
			return builtTransport{}, fmt.Errorf("%s does not support e2e_encryption", link.Transport)
		}
		name := link.Transport
		path, packageKey, err := ensureScriptPackage(name, profileDir)
		if err != nil {
			return builtTransport{}, err
		}
		params := map[string]interface{}{
			"path":   path,
			"pubkey": packageKey,
			"name":   name,
		}
		tr, err := registry.New(transportScript, link.URL, params, registry.Options{Base: tcfg})
		if err != nil {
			return builtTransport{}, err
		}
		return builtTransport{trans: tr, handover: reconnectHandover{tr}}, nil
	}
	return builtTransport{}, fmt.Errorf("unsupported transport %q", link.Transport)
}

// applyManualCookies подаёт транспорту cookie из настройки `manualCookies`: путь, не зависящий от
// того, умеет ли хост отдавать cookie из окна проверки. Возвращает число принятых пар.
func applyManualCookies(raw string, provider transport.CookieProvider) int {
	raw = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), "Cookie:"))
	if raw == "" || provider == nil {
		return 0
	}
	pairs := 0
	for _, part := range strings.Split(raw, ";") {
		if name, _, ok := strings.Cut(strings.TrimSpace(part), "="); ok && name != "" {
			pairs++
		}
	}
	if pairs == 0 {
		return 0
	}
	provider.ProvideCookies(raw)
	return pairs
}

// settingDuration — значение настройки в секундах (MODULE_API §2.11). Непарсящееся/нулевое →
// дефолт: хост ВСЕГДА шлёт значение, но модуль обязан пережить и пустое.
func settingDuration(cfg map[string]string, key string, defSec int) time.Duration {
	if v, err := strconv.Atoi(strings.TrimSpace(cfg[key])); err == nil && v > 0 {
		return time.Duration(v) * time.Second
	}
	return time.Duration(defSec) * time.Second
}

// waitTransportUp — ограниченное ожидание готовности транспорта. Потолок — ЧУТЬ МЕНЬШЕ хостового
// READY_TIMEOUT (~95с): дождаться собственного дедлайна и выйти чисто лучше, чем быть убитым
// снаружи, потому что чистый выход хост лечит немедленным перезапуском.
//
// ⚠ Опрос, а не событие: у апстримного интерфейса `transport.Transport` нет канала готовности,
// только `IsConnected()`. Заводить свой означало бы править апстримную абстракцию ради того, что
// опрос раз в 200 мс решает без последствий.
//
// netDown — «хост сказал: годной сети нет» (событие `netlost`, снимается `netback`; MODULE_API
// §2.8). Флаг, а не канал: читателю нужно текущее состояние, а не история переходов.
var netDown atomic.Bool

func waitTransportUp(t transport.Transport) bool {
	return waitTransportUpFor(t, readyWaitBudget)
}

func waitTransportUpFor(t transport.Transport, budget time.Duration) bool {
	deadline := time.Now().Add(budget)
	for time.Now().Before(deadline) {
		if t.IsConnected() {
			return true
		}
		time.Sleep(transportUpPoll)
		// ⛔ Время БЕЗ СЕТИ в бюджет не идёт. «Транспорт не поднялся за 1m30s» — утверждение о
		// транспорте, и выход ради рестарта хостом чинит ровно те случаи, где виноват транспорт.
		// Пока сети нет, рестарт не меняет НИЧЕГО: новый процесс упрётся в то же самое и умрёт
		// через те же 90 с — цикл перезапусков на всё время обрыва вместо тихого ожидания.
		// ⚠ Флаг ставит ТОЛЬКО хост (`netlost`): «сеть есть, но транспорт не отвечает» — это
		// по-прежнему вина транспорта, и бюджет там обязан тикать.
		//
		// ⛔ ПОЛЯРНОСТЬ. Дедлайн отодвигается, когда сети НЕТ, — только так «время без сети не
		// идёт в бюджет». Обратное условие (`!netDown`) отодвигало его при ЖИВОЙ сети, то есть
		// ровно на тот же шаг, на который продвигались часы: `time.Now()` и `deadline` росли
		// синхронно, и цикл не завершался НИКОГДА — вместо честной сдачи за readyWaitBudget
		// модуль ждал молча, пока его не снимет хост по своему READY_TIMEOUT. Вторая половина
		// той же перевёрнутости: при пропавшей сети бюджет, наоборот, истекал ровно по часам —
		// то есть модуль сдавался именно тогда, когда рестарт заведомо ничего не чинит.
		if netDown.Load() || captchaPending.Load() {
			deadline = deadline.Add(transportUpPoll)
		}
	}
	return t.IsConnected()
}

// handleConn — CONNECT-путь модуля. Сам протокол SOCKS5 (приветствие, user/pass, разбор запроса,
// реле) — канон shared/socks5; модулю принадлежит только ТРАНСПОРТ: дозвон через свой туннель.
func handleConn(c net.Conn, user, pass string, tun *nodetunnel.TCPTunnel, resolver *protectedResolver, dialTimeout time.Duration) {
	defer c.Close()
	br := bufio.NewReader(c)

	req, ok := socksHandshake(c, br, user, pass)
	if !ok {
		return
	}
	if req.Cmd == socksCmdUDPAssociate {
		// UDP ASSOCIATE не поддерживаем ОСОЗНАННО, а не по недоделке: gVisor-стек туннеля
		// регистрирует один только `tcp.NewProtocol`, а exit-node отдаёт пакеты в raw-socket TCP —
		// произвольный UDP по этому транспорту не проходит физически. Честный `0x07` лучше, чем
		// принятая ассоциация, из которой ничего не уходит: UDP-каскад за таким модулем не
		// поднимется в любом случае, и различаться должны причина и диагноз (§2.3 п.6).
		_, _ = c.Write(socksRep(0x07))
		return
	}

	host := req.TargetLabel()
	target := net.JoinHostPort(host, strconv.Itoa(int(req.Port)))
	dialStart := time.Now()

	ip, rerr := resolveV4(req, resolver)
	if rerr != nil {
		log.Printf("[SOCKS] resolve FAILED host=%s err=%v", host, rerr)
		// 0x04 host unreachable, а не 0x01: адресат назван корректно, но этой семьёй адресов
		// туннель не ходит — это «до него отсюда нет пути», а не «что-то пошло не так».
		_, _ = c.Write(socksRep(0x04))
		return
	}

	// DialTCP больше не принимает контекст: бюджет дозвона держим сами, иначе настройка
	// dialTimeoutSec перестала бы влиять и заведомо недостижимая цель висела бы до общего
	// таймаута транспорта.
	type dialResult struct {
		conn net.Conn
		err  error
	}
	results := make(chan dialResult, 1)
	go func() {
		c, err := tun.DialTCP(net.JoinHostPort(ip, strconv.Itoa(int(req.Port))))
		results <- dialResult{c, err}
	}()

	var up net.Conn
	var err error
	select {
	case res := <-results:
		up = res.conn
		err = res.err
	case <-time.After(dialTimeout):
		err = context.DeadlineExceeded
	}
	if err != nil {
		log.Printf("[SOCKS] tunnel dial FAILED target=%s ip=%s elapsed=%v err=%v", target, ip, time.Since(dialStart), err)
		_, _ = c.Write(socksRep(0x01))
		return
	}
	defer up.Close()
	if _, err := c.Write(socksRep(0x00)); err != nil {
		return
	}
	relayBidi(c, br, up, target, dialStart)
}

// resolveV4 — адресат как ЛИТЕРАЛЬНЫЙ IPv4. Туннель OpenFlux несёт только IPv4 (клиентский
// netstack поднят на 10.10.10.2/24 с одним `ipv4.NewProtocol`), поэтому отбор семьи — здесь, в
// одной точке, а не отдельно у литерала и отдельно у домена.
func resolveV4(req socksRequest, resolver *protectedResolver) (string, error) {
	if req.IsIP() {
		if !req.IP.Is4() && !req.IP.Is4In6() {
			return "", fmt.Errorf("IPv6 target %v: tunnel is IPv4-only", req.IP)
		}
		return req.IP.Unmap().String(), nil
	}
	ips, err := resolver.LookupHost(req.Host)
	if err != nil {
		return "", err
	}
	for _, s := range ips {
		if a := net.ParseIP(s); a != nil && a.To4() != nil {
			return a.To4().String(), nil
		}
	}
	return "", fmt.Errorf("no IPv%d address for %s (got %v)", dnsQueryFamilyV4, req.Host, ips)
}

// handoverer — реакция на событие хоста (§2.8), реализована и yandex.YandexDocsTransport, и
// oneme.OneMeTransport. Отдельный локальный интерфейс, а не метод на `transport.Transport`: тот
// живёт в transport.go, который обязан оставаться дословной копией openflux-server (см. этого
// файла шапку и examples/moduleopenflux/README.md) — добавлять в него что-то модульное нельзя.
type handoverer interface{ Handover() }

// captchaMode — §2.11: как модуль разбирается с проверкой Яндекса.
type captchaMode int

const (
	captchaAuto captchaMode = iota
	captchaWebviewOnly
	captchaOff
)

func parseCaptchaMode(raw string) captchaMode {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "wv", "webview":
		return captchaWebviewOnly
	case "off", "none":
		return captchaOff
	default:
		return captchaAuto
	}
}

// captchaSolveModeFor переводит настройку модуля в режим транспорта.
//
// ⛔ auto ОБЯЗАН давать Native. Пустое значение (то, что стоит после конструктора) — это Off,
// а Off означает «капчу не решать»: транспорт вернёт errCaptchaBlocked и в модуле не поднимется
// вовсе, хост будет перезапускать его каждые readyWaitBudget. Именно так модуль и не подключался.
func captchaSolveModeFor(mode captchaMode) yandex.CaptchaSolveMode {
	switch mode {
	case captchaWebviewOnly:
		// Проверку решает окно хоста, внутренний PoW не тратим.
		return yandex.CaptchaSolveModeExternal
	case captchaOff:
		return yandex.CaptchaSolveModeOff
	default:
		return yandex.CaptchaSolveModeNative
	}
}

// cookieUserAgent удалён: UA берётся у транспорта (yandex.BrowserUserAgent), иначе окно и сеть
// разошлись бы по UA и пропуск не засчитался бы.

// captchaWindowMu — одно окно на капчу: транспорт шлёт событие на каждой неудачной попытке, и
// без замка хост получил бы пачку окон вместо одного.
var captchaWindowMu sync.Mutex

// solveCaptchaByWebView открывает окно webview, которое рисует хост (§2.7), и возвращает
// заголовок `Cookie` для транспорта. Cookie приходят ВКЛЮЧАЯ HttpOnly — ради этого и нужен
// `collectCookies`: из JS страницы сессионные cookie недоступны, а без них проверка не пройдена.
//
// Правило строится по объявленным хостом возможностям (HOST_FEATURES): поле, которого хост не знает,
// он молча выбрасывает, и тогда окно либо не закроется само (без leavePattern), либо вернётся
// вовсе без cookie — тихий сбой без единой ошибки.
//
// Второй аргумент — `cancelled`: различать «человек закрыл окно» и «окно не дало cookie».
var hostFeaturesRaw string

func hostFeaturesDeclared() bool { return strings.TrimSpace(hostFeaturesRaw) != "" }

// hostCan — хост может исполнить возможность. Хост, который HOST_FEATURES не присылает вовсе, —
// старый: он мог поддерживать поле и без объявления, поэтому пробуем, а не отказываем заранее.
func hostCan(feature string) bool { return !hostFeaturesDeclared() || hostSupports(feature) }

// Запасной путь для хоста без webview.cookies: JS в окне сам отдаёт document.cookie (без HttpOnly)
// через мост window.antinet, когда страница ушла с проверки.
const captchaBridgeJS = `(function(){var sent=false;function tick(){if(sent||document.readyState!=="complete")return;` +
	`if(/showcaptcha|captcha|passport\.yandex/.test(location.href))return;` +
	`if(window.antinet&&window.antinet.submit){sent=true;window.antinet.submit({cookie:document.cookie,url:location.href});}}` +
	`setInterval(tick,700);})();`

func cookiesFromBridgeValue(res string) map[string]string {
	env := actionResultEnvelope(res)
	var obj map[string]any
	switch v := env["value"].(type) {
	case map[string]any:
		obj = v
	case string:
		_ = json.Unmarshal([]byte(v), &obj)
	}
	raw, _ := obj["cookie"].(string)
	jar := map[string]string{}
	for _, part := range strings.Split(raw, ";") {
		if name, value, ok := strings.Cut(strings.TrimSpace(part), "="); ok && name != "" {
			jar[name] = value
		}
	}
	return jar
}

func solveCaptchaByWebView(profileDir, docURL string) (string, bool) {
	nativeCookies := hostCan("webview.cookies")
	bridge := hostCan("webview.bridge")
	if !nativeCookies && !bridge {
		declared := hostFeaturesRaw
		emitLog(ofText.captchaNoHostSupportFmt, declared)
		return "", false
	}
	ids := fmt.Sprintf("of-captcha-%d", time.Now().UnixNano())
	rule := map[string]any{
		"type":      "webview",
		"title":     ofText.captchaWindowTitle,
		"text":      ofText.captchaWindowText,
		"url":       docURL,
		"userAgent": yandex.BrowserUserAgent(),
	}
	if nativeCookies {
		rule["collectCookies"] = true
	}
	if bridge {
		rule["injectJs"] = captchaBridgeJS
	}
	if hostCan("webview.leavePattern") {
		rule["leavePattern"] = []string{"showcaptcha", "passport.yandex"}
	}
	if hostCan("webview.doneButton") {
		rule["doneButton"] = true
	}
	if hostCan("webview.loadBudget") {
		rule["urlTimeoutSec"] = captchaLoadBudgetSec
	}
	sent := make([]string, 0, len(rule))
	for key := range rule {
		sent = append(sent, key)
	}
	sort.Strings(sent)
	log.Printf("[WBV] opening id=%s url=%s fields=%v hostFeatures=%q", ids, docURL, sent, hostFeaturesRaw)
	declared := hostFeaturesRaw
	if !hostFeaturesDeclared() {
		declared = "-"
	}
	emitLog(ofText.captchaOpenedFmt, declared)
	res, cancelled := runAction(profileDir, ids, rule)
	if cancelled {
		log.Printf("[WBV] id=%s cancelled or timed out", ids)
		return "", true
	}
	jar := actionResultCookieJar(res)
	via := "host cookies"
	if len(jar) == 0 {
		jar = cookiesFromBridgeValue(res)
		via = "bridge"
	}
	names := make([]string, 0, len(jar))
	for name := range jar {
		names = append(names, name)
	}
	sort.Strings(names)
	envKeys := make([]string, 0, 4)
	for key := range actionResultEnvelope(res) {
		envKeys = append(envKeys, key)
	}
	sort.Strings(envKeys)
	log.Printf("[WBV] id=%s answered envelope=%v cookies=%d via=%s names=%v", ids, envKeys, len(jar), via, names)
	emitLog(ofText.captchaAnsweredFmt, len(jar), via)
	return cookieHeader(jar), false
}

// cookieHeader собирает заголовок `Cookie` из jar'а «имя → значение». Порядок сортируется, иначе
// заголовок скакал бы от запуска к запуску (итерация по карте случайна), а Яндекс иногда
// чувствителен к порядку пар. Значения не экранируются: они уже пришли от хоста готовыми.
func cookieHeader(jar map[string]string) string {
	if len(jar) == 0 {
		return ""
	}
	names := make([]string, 0, len(jar))
	for name := range jar {
		names = append(names, name)
	}
	sort.Strings(names)
	parts := make([]string, 0, len(names))
	for _, name := range names {
		parts = append(parts, name+"="+jar[name])
	}
	return strings.Join(parts, "; ")
}

// attachCaptchaSolver подписывает helper'а на события транспорта: мост причин отказа в журнал хоста
// и, если есть кому отдать cookie, окно проверки.
//
// Когда открывать окно. `wv` — сразу на событие проверки. `auto` — только после того, как внутренний
// PoW не справился, то есть на отказ с причиной captcha_*: событие проверки приходит ДО попытки PoW,
// и раньше «второе событие в пределах 90 с» не наступало никогда — после неудачи Яндекс-транспорт
// ждёт captchaCooldown (3 мин), а helper за это время выходит по readyWaitBudget (90 с) и
// стартует заново с чистым счётчиком, так что окно не открывалось вовсе.
//
// provider передаётся ЯВНО, а не достаётся проверкой типа из `trans`: обёртки Transport не поднимают
// ProvideCookies, и проверка типа на обёртке молча вернула бы false.
const captchaLoadBudgetSec = 60

const (
	captchaWindowCooldown = 5 * time.Minute
	retryReasonCaptcha    = "captcha"
)

var captchaWindow = solveCaptchaByWebView

var sessionReady atomic.Bool

// Отмена окна на пути подключения — отказ человека (MODULE_API §2.7): выходим, не поднимая туннель,
// и хост выбирает следующий конфиг; на живой сессии отмена её не рвёт.
var exitOnCancelledCheck = func() { log.Fatalf("captcha window cancelled by the user before the session was up") }

func attachCaptchaSolver(trans transport.Transport, provider transport.CookieProvider, profileDir string, mode captchaMode) {
	solve := mode != captchaOff && provider != nil
	var (
		mu            sync.Mutex
		captchaURL    string
		windowBlocked time.Time
	)

	openWindow := func() {
		mu.Lock()
		docURL, blocked := captchaURL, time.Now().Before(windowBlocked)
		mu.Unlock()
		if docURL == "" || blocked || !captchaPending.CompareAndSwap(false, true) {
			return
		}
		go func() {
			captchaWindowMu.Lock()
			defer captchaWindowMu.Unlock()
			jar, cancelled := captchaWindow(profileDir, docURL)
			captchaPending.Store(false)
			if cancelled || jar == "" {
				mu.Lock()
				windowBlocked = time.Now().Add(captchaWindowCooldown)
				mu.Unlock()
				if cancelled {
					emitLog(ofText.captchaClosedLog)
					if !sessionReady.Load() {
						exitOnCancelledCheck()
					}
				} else {
					emitLog(ofText.captchaNoCookiesLog)
				}
				return
			}
			emitLog(ofText.captchaGotCookiesLog)
			provider.ProvideCookies(jar)
			transport.ForceReconnect(trans)
		}()
	}

	transport.SetEventCallback(trans, func(code, detail string) {
		switch code {
		case transport.EventRetrying:
			parts := strings.SplitN(detail, "|", 4)
			if len(parts) != 4 {
				emitLog(ofText.attemptFailedPlainFmt, detail)
				return
			}
			emitLog(ofText.attemptFailedFmt, parts[0], parts[2], parts[3], parts[1])
			emitStatus(statusDegraded, "connection attempt failed: "+parts[2])
			if solve && strings.Contains(parts[2], retryReasonCaptcha) {
				openWindow()
			}
		case transport.EventConnected:
			emitLog(ofText.transportUpFmt, detail)
			emitStatus(statusOK, "transport up")
		case transport.EventCaptchaRequired:
			if detail == "" {
				return
			}
			mu.Lock()
			captchaURL = detail
			mu.Unlock()
			if solve && mode == captchaWebviewOnly {
				openWindow()
			}
		}
	})
}

var captchaPending atomic.Bool

// parseDNSEvent — разбор события хоста `dns=<ip[,ip...]>` (MODULE_API §2.8). `true` — событие
// ИМЕННО это; на любом другом возвращает `false`, и вызывающий идёт своим `switch`.
//
// Префиксная форма с полезной нагрузкой, а не голое имя причины: список обязан приехать ВМЕСТЕ с
// событием. Хост узнаёт новые резолверы ровно в момент смены сети, а обратного канала «спроси у
// хоста» у модуля нет — голое имя заставило бы его гадать, откуда взять адреса.
//
// Разбор — КАНОННЫЙ `normalizeDNSServers` (shared/dns), тот же, которым `newProtectedResolver`
// читает `DNS_SERVERS` из конфига: формат один, и вторая его копия разошлась бы с первой ровно
// там, где список приходит по второму пути. Своя копия здесь уже была и уже разошлась — не
// приводила голый IP к `ip:53`.
//
// Пустой список (`dns=`) НЕ считается событием: стирать рабочие резолверы по сообщению, в котором
// ничего нет, — худший исход, чем проигнорировать его.
func parseDNSEvent(event string) ([]string, bool) {
	const prefix = "dns="
	if !strings.HasPrefix(event, prefix) {
		return nil, false
	}
	list := normalizeDNSCsv(strings.TrimPrefix(event, prefix))
	if len(list) == 0 {
		return nil, false
	}
	return list, true
}
