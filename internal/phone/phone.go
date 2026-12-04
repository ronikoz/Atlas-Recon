// Package phone parses E.164 numbers and builds search links.
package phone

import (
	"fmt"
	"net/url"
	"strings"
	"unicode"

	"github.com/nyaruka/phonenumbers"
)

// Result is a parsed phone number plus reconnaissance links.
type Result struct {
	Valid         bool              `json:"valid"`
	Input         string            `json:"input"`
	E164          string            `json:"e164,omitempty"`
	International string            `json:"international,omitempty"`
	National      string            `json:"national,omitempty"`
	RegionCode    string            `json:"region_code,omitempty"`
	CallingCode   string            `json:"calling_code,omitempty"`
	LineType      string            `json:"line_type,omitempty"`
	Carrier       string            `json:"carrier,omitempty"`
	Dorks         map[string]string `json:"dorks,omitempty"`
	SocialLinks   map[string]string `json:"social_links,omitempty"`
	Error         string            `json:"error,omitempty"`
}

// Analyze parses a phone number. The number should include a country code.
func Analyze(number string) Result {
	if parsed, ok := analyzeWithPlan(number); ok {
		return parsed
	}
	out := Result{Input: strings.TrimSpace(number), Dorks: map[string]string{}, SocialLinks: map[string]string{}}
	digits := digitsOnly(out.Input)
	if out.Input == "" || len(digits) < 8 || len(digits) > 15 {
		out.Error = "enter a number with country code, 8 to 15 digits"
		return out
	}
	if !strings.HasPrefix(strings.TrimSpace(out.Input), "+") && !strings.HasPrefix(digits, "1") && len(digits) < 10 {
		out.Error = "include a leading + and country code"
		return out
	}
	code, region := matchCallingCode(digits)
	if code == "" {
		out.Error = "unknown country calling code"
		return out
	}
	national := strings.TrimPrefix(digits, code)
	out.Valid = true
	out.CallingCode = code
	out.RegionCode = region
	out.E164 = "+" + digits
	out.International = "+" + code + " " + national
	out.National = national
	out.Dorks = dorks(out.E164, out.National)
	out.SocialLinks = social(out.E164)
	return out
}

func digitsOnly(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsDigit(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func matchCallingCode(digits string) (string, string) {
	bestCode, bestRegion := "", ""
	for code, region := range callingCodes {
		if strings.HasPrefix(digits, code) && len(code) > len(bestCode) {
			bestCode, bestRegion = code, region
		}
	}
	return bestCode, bestRegion
}

func social(e164 string) map[string]string {
	clean := strings.TrimPrefix(e164, "+")
	return map[string]string{
		"WhatsApp": fmt.Sprintf("https://wa.me/%s", clean),
		"Telegram": fmt.Sprintf("https://t.me/%s", clean),
		"Viber":    fmt.Sprintf("viber://chat?number=%s", clean),
		"Skype":    fmt.Sprintf("skype:%s?call", clean),
		"FaceTime": fmt.Sprintf("facetime://%s", clean),
	}
}

func dorks(e164, national string) map[string]string {
	qBase := `"` + e164 + `"`
	qNat := `"` + national + `"`
	link := func(q string) string {
		return "https://www.google.com/search?q=" + url.QueryEscape(q)
	}
	return map[string]string{
		"General Search":     link(qBase),
		"National Format":    link(qNat),
		"Facebook":           link("site:facebook.com " + qBase),
		"Twitter":            link("site:twitter.com " + qBase),
		"LinkedIn":           link("site:linkedin.com " + qBase),
		"Instagram":          link("site:instagram.com " + qBase),
		"Documents":          link("filetype:pdf OR filetype:doc " + qBase),
		"Pastebin":           link("site:pastebin.com OR site:nomorobo.com " + qBase),
		"TrueCaller":         link("site:truecaller.com OR site:sync.me " + qBase),
		"Disposable Numbers": link("site:receive-smss.com OR site:receive-sms-online.info " + qBase),
	}
}

// Format renders a phone result.
func Format(result Result) string {
	if !result.Valid {
		return "Error parsing number: " + result.Error + "\n"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Phone: %s\n", result.Input)
	fmt.Fprintf(&b, "E.164: %s\n", result.E164)
	fmt.Fprintf(&b, "International: %s\n", result.International)
	fmt.Fprintf(&b, "Region: %s (+%s)\n", result.RegionCode, result.CallingCode)
	if result.LineType != "" {
		fmt.Fprintf(&b, "Line type: %s\n", result.LineType)
	}
	if result.Carrier != "" {
		fmt.Fprintf(&b, "Carrier: %s\n", result.Carrier)
	}
	b.WriteString("Social links:\n")
	for name, link := range result.SocialLinks {
		fmt.Fprintf(&b, "  %s: %s\n", name, link)
	}
	b.WriteString("Search links:\n")
	for name, link := range result.Dorks {
		fmt.Fprintf(&b, "  %s: %s\n", name, link)
	}
	return b.String()
}

func analyzeWithPlan(number string) (Result, bool) {
	raw := strings.TrimSpace(number)
	num, err := phonenumbers.Parse(raw, "")
	if err != nil || !phonenumbers.IsPossibleNumber(num) {
		return Result{}, false
	}
	region := phonenumbers.GetRegionCodeForNumber(num)
	if region == "" {
		return Result{}, false
	}
	e164 := phonenumbers.Format(num, phonenumbers.E164)
	national := strings.TrimSpace(phonenumbers.Format(num, phonenumbers.NATIONAL))
	out := Result{
		Valid:         true,
		Input:         raw,
		E164:          e164,
		International: strings.TrimSpace(phonenumbers.Format(num, phonenumbers.INTERNATIONAL)),
		National:      national,
		RegionCode:    region,
		CallingCode:   fmt.Sprintf("%d", num.GetCountryCode()),
		LineType:      lineTypeName(phonenumbers.GetNumberType(num)),
		Dorks:         dorks(e164, digitsOnly(national)),
		SocialLinks:   social(e164),
	}
	if carrier, err := phonenumbers.GetCarrierForNumber(num, "en"); err == nil {
		out.Carrier = carrier
	}
	return out, true
}

func lineTypeName(kind phonenumbers.PhoneNumberType) string {
	switch kind {
	case phonenumbers.FIXED_LINE:
		return "FIXED_LINE"
	case phonenumbers.MOBILE:
		return "MOBILE"
	case phonenumbers.FIXED_LINE_OR_MOBILE:
		return "FIXED_LINE_OR_MOBILE"
	case phonenumbers.TOLL_FREE:
		return "TOLL_FREE"
	case phonenumbers.PREMIUM_RATE:
		return "PREMIUM_RATE"
	case phonenumbers.SHARED_COST:
		return "SHARED_COST"
	case phonenumbers.VOIP:
		return "VOIP"
	case phonenumbers.PERSONAL_NUMBER:
		return "PERSONAL_NUMBER"
	case phonenumbers.PAGER:
		return "PAGER"
	case phonenumbers.UAN:
		return "UAN"
	case phonenumbers.VOICEMAIL:
		return "VOICEMAIL"
	default:
		return "UNKNOWN"
	}
}

// callingCodes maps ITU prefixes to a region. Longer prefixes win.
var callingCodes = map[string]string{
	"1": "US", "7": "RU", "20": "EG", "27": "ZA", "30": "GR", "31": "NL", "32": "BE",
	"33": "FR", "34": "ES", "36": "HU", "39": "IT", "40": "RO", "41": "CH", "43": "AT",
	"44": "GB", "45": "DK", "46": "SE", "47": "NO", "48": "PL", "49": "DE", "51": "PE",
	"52": "MX", "53": "CU", "54": "AR", "55": "BR", "56": "CL", "57": "CO", "58": "VE",
	"60": "MY", "61": "AU", "62": "ID", "63": "PH", "64": "NZ", "65": "SG", "66": "TH",
	"81": "JP", "82": "KR", "84": "VN", "86": "CN", "90": "TR", "91": "IN", "92": "PK",
	"93": "AF", "94": "LK", "95": "MM", "98": "IR", "212": "MA", "213": "DZ", "216": "TN",
	"218": "LY", "220": "GM", "221": "SN", "234": "NG", "254": "KE", "255": "TZ",
	"256": "UG", "260": "ZM", "263": "ZW", "351": "PT", "352": "LU", "353": "IE",
	"354": "IS", "358": "FI", "370": "LT", "371": "LV", "372": "EE", "380": "UA",
	"381": "RS", "385": "HR", "386": "SI", "420": "CZ", "421": "SK", "852": "HK",
	"853": "MO", "855": "KH", "856": "LA", "880": "BD", "886": "TW", "960": "MV",
	"961": "LB", "962": "JO", "963": "SY", "964": "IQ", "965": "KW", "966": "SA",
	"967": "YE", "968": "OM", "970": "PS", "971": "AE", "972": "IL", "973": "BH",
	"974": "QA", "975": "BT", "976": "MN", "977": "NP", "992": "TJ", "993": "TM",
	"994": "AZ", "995": "GE", "996": "KG", "998": "UZ",
}
