// asset_icons.go：资产模块「站点图标」的后台抓取与读取。
//
// 抓取目标是 assets 里出现过的 host（优先 root_domain），而不是任意 URL：
//   - 用户在 UI 里触发一次扫描；
//   - 后台并发抓取首页 HTML 里的 <link rel="...icon">，找不到再回退 /favicon.ico；
//   - 图标字节缓存到 site_icons，前端只读列表与图片。
//
// 安全边界：只访问资产库中已存在的 host，避免把扫描接口变成任意 SSRF；
// 单请求 8s 超时、图标最大 256KB、整轮最多 300 个站点。
package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"artex/db"
)

const (
	maxIconScanTargets = 300
	maxIconBytes       = 256 << 10
	maxIconPageBytes   = 512 << 10
	iconScanWorkers    = 6
)

var iconClient = &http.Client{
	Timeout: 8 * time.Second,
	Transport: &http.Transport{
		// 资产常是自签证书/内网证书；图标抓取只取公开的 favicon，不校验证书。
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // 资产常是自签/内网证书
		Proxy:           nil,
	},
}

var (
	iconLinkTagRe = regexp.MustCompile(`(?is)<link\b[^>]*>`)
	iconRelRe     = regexp.MustCompile(`(?is)\brel\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	iconHrefRe    = regexp.MustCompile(`(?is)\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
)

type assetIconDTO struct {
	Host        string `json:"host"`
	RootDomain  string `json:"root_domain"`
	Assets      int    `json:"assets"`
	Status      string `json:"status"`
	ContentType string `json:"content_type"`
	IconURL     string `json:"icon_url"`
	PageURL     string `json:"page_url"`
	Error       string `json:"error"`
	FetchedAt   string `json:"fetched_at"`
	HasIcon     bool   `json:"has_icon"`
	SignedURL   string `json:"signed_url"`
}

func iconDTO(item db.SiteIcon) assetIconDTO {
	dto := assetIconDTO{
		Host: item.Host, RootDomain: item.RootDomain, Assets: item.Assets,
		Status: item.Status, ContentType: item.ContentType, IconURL: item.IconURL,
		PageURL: item.PageURL, Error: item.Error, HasIcon: item.HasIcon,
	}
	if item.FetchedAt != nil {
		dto.FetchedAt = item.FetchedAt.Format(time.RFC3339)
	}
	return dto
}

func (s *Server) listAssetIcons(w http.ResponseWriter, r *http.Request) {
	store := s.assetStore()
	if store == nil {
		writeErr(w, 503, "数据库暂时不可用，请稍后重试")
		return
	}
	items, err := store.ListSiteIcons(500)
	if err != nil {
		writeErrRedacted(w, 500, err.Error())
		return
	}
	out := make([]assetIconDTO, 0, len(items))
	for _, item := range items {
		dto := iconDTO(item)
		dto.SignedURL = s.signedIconURL(item.Host)
		out = append(out, dto)
	}
	s.iconScanMu.Lock()
	running := s.iconScanRunning
	s.iconScanMu.Unlock()
	writeJSON(w, 200, map[string]any{"items": out, "scanning": running})
}

func (s *Server) scanAssetIcons(w http.ResponseWriter, r *http.Request) {
	store := s.assetStore()
	if store == nil {
		writeErr(w, 503, "数据库暂时不可用，请稍后重试")
		return
	}
	s.iconScanMu.Lock()
	if s.iconScanRunning {
		s.iconScanMu.Unlock()
		writeJSON(w, 202, map[string]any{"started": false, "reason": "already_running"})
		return
	}
	s.iconScanRunning = true
	s.iconScanMu.Unlock()

	go s.runAssetIconScan(store)
	writeJSON(w, 202, map[string]any{"started": true})
}

func (s *Server) runAssetIconScan(store *db.AssetStore) {
	defer func() {
		s.iconScanMu.Lock()
		s.iconScanRunning = false
		s.iconScanMu.Unlock()
	}()
	ctx, cancel := context.WithTimeout(s.ctx, 10*time.Minute)
	defer cancel()

	targets, err := store.SiteIconTargets(maxIconScanTargets)
	if err != nil {
		return
	}
	sem := make(chan struct{}, iconScanWorkers)
	var wg sync.WaitGroup
loop:
	for _, target := range targets {
		select {
		case <-ctx.Done():
			break loop
		case sem <- struct{}{}:
		}
		wg.Add(1)
		go func(item db.SiteIcon) {
			defer wg.Done()
			defer func() { <-sem }()
			if ctx.Err() != nil {
				return
			}
			_ = store.MarkSiteIcon(item.Host, "fetching", "")
			data, contentType, iconURL, pageURL, err := fetchSiteIcon(ctx, item.Host)
			if err != nil {
				_ = store.MarkSiteIcon(item.Host, "error", truncateErr(err.Error(), 240))
				return
			}
			item.RootDomain = strings.TrimSpace(item.RootDomain)
			item.ContentType = contentType
			item.IconURL = iconURL
			item.PageURL = pageURL
			_ = store.PutSiteIcon(item, data)
		}(target)
	}
	wg.Wait()
}

func (s *Server) assetIconImage(w http.ResponseWriter, r *http.Request) {
	store := s.assetStore()
	if store == nil {
		http.Error(w, "database unavailable", http.StatusServiceUnavailable)
		return
	}
	host := strings.TrimSpace(r.PathValue("host"))
	if host == "" || strings.ContainsAny(host, "\r\n") {
		http.NotFound(w, r)
		return
	}
	if !s.assetIconSigOK(host, r.URL.Query().Get("exp"), r.URL.Query().Get("sig")) {
		if tok := extractToken(r); tok == "" || !verifyJWT(tok, s.jwtKey) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
	}
	data, contentType, err := store.SiteIconData(host)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "icon read failed", http.StatusInternalServerError)
		return
	}
	if contentType == "" {
		contentType = http.DetectContentType(data)
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(data)
}

// fetchSiteIcon 先读首页的 <link rel="icon">，失败再试 /favicon.ico。
func fetchSiteIcon(ctx context.Context, rawHost string) (data []byte, contentType, iconURL, pageURL string, err error) {
	host := normalizeIconHost(rawHost)
	if host == "" {
		return nil, "", "", "", fmt.Errorf("空 host")
	}

	schemes := []string{"https", "http"}
	var lastErr error

	// 1) 首页 + link rel=icon
	for _, scheme := range schemes {
		page := scheme + "://" + host + "/"
		body, finalURL, err := getLimited(ctx, page, "text/html,application/xhtml+xml", maxIconPageBytes)
		if err == nil {
			base, _ := url.Parse(finalURL)
			for _, candidate := range iconCandidates(string(body)) {
				ref, err := url.Parse(candidate)
				if err != nil {
					continue
				}
				if base != nil {
					ref = base.ResolveReference(ref)
				}
				iconData, ct, err := getLimited(ctx, ref.String(), "image/*,*/*;q=0.8", maxIconBytes)
				if err != nil || !looksLikeImage(ct, ref.Path, iconData) {
					continue
				}
				return iconData, normalizedContentType(ct, ref.Path, iconData), ref.String(), finalURL, nil
			}
		} else {
			lastErr = err
		}
	}

	// 2) /favicon.ico 回退
	for _, scheme := range schemes {
		iconURL := scheme + "://" + host + "/favicon.ico"
		iconData, ct, err := getLimited(ctx, iconURL, "image/*,*/*;q=0.8", maxIconBytes)
		if err == nil && looksLikeImage(ct, "/favicon.ico", iconData) {
			return iconData, normalizedContentType(ct, "/favicon.ico", iconData), iconURL, iconURL, nil
		}
		if err != nil {
			lastErr = err
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("未找到站点图标")
	}
	return nil, "", "", "", lastErr
}

func getLimited(ctx context.Context, target, accept string, limit int64) ([]byte, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; ALKAID-AssetIcon/1.0)")
	req.Header.Set("Accept", accept)
	resp, err := iconClient.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, "", err
	}
	if int64(len(body)) > limit {
		return nil, "", fmt.Errorf("响应超过 %d 字节", limit)
	}
	return body, resp.Header.Get("Content-Type"), nil
}

func iconCandidates(html string) []string {
	var apple, icons, masks []string
	for _, tag := range iconLinkTagRe.FindAllString(html, -1) {
		rel := firstMatch(iconRelRe, tag)
		href := firstMatch(iconHrefRe, tag)
		if rel == "" || href == "" {
			continue
		}
		rel = strings.ToLower(rel)
		if !strings.Contains(rel, "icon") {
			continue
		}
		switch {
		case strings.Contains(rel, "apple-touch-icon"):
			apple = append(apple, href)
		case strings.Contains(rel, "mask-icon"):
			masks = append(masks, href)
		default:
			icons = append(icons, href)
		}
	}
	// 优先 apple-touch-icon（通常更大更清晰），其次普通 icon；mask-icon 是单色 SVG，最后。
	out := append(apple, icons...)
	out = append(out, masks...)
	// 去重 + 最多 4 个候选，避免一个页面挂几十个 icon 时把抓取拖长。
	seen := map[string]bool{}
	unique := out[:0]
	for _, item := range out {
		item = strings.TrimSpace(item)
		if item == "" || seen[item] {
			continue
		}
		seen[item] = true
		unique = append(unique, item)
		if len(unique) >= 4 {
			break
		}
	}
	return unique
}

func firstMatch(re *regexp.Regexp, value string) string {
	m := re.FindStringSubmatch(value)
	if m == nil {
		return ""
	}
	for i := 1; i < len(m); i++ {
		if m[i] != "" {
			return m[i]
		}
	}
	return ""
}

func looksLikeImage(contentType, path string, data []byte) bool {
	if len(data) == 0 {
		return false
	}
	if strings.HasPrefix(strings.ToLower(contentType), "image/") {
		return true
	}
	lower := strings.ToLower(path)
	for _, ext := range []string{".ico", ".png", ".svg", ".gif", ".jpg", ".jpeg", ".webp"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	// 有些站点返回 application/octet-stream；用文件头兜底。
	head := http.DetectContentType(data)
	return strings.HasPrefix(head, "image/")
}

func normalizedContentType(contentType, path string, data []byte) string {
	ct := strings.ToLower(strings.TrimSpace(strings.Split(contentType, ";")[0]))
	if ct != "" && ct != "application/octet-stream" {
		return ct
	}
	switch {
	case strings.HasSuffix(strings.ToLower(path), ".svg"):
		return "image/svg+xml"
	case strings.HasSuffix(strings.ToLower(path), ".png"):
		return "image/png"
	case strings.HasSuffix(strings.ToLower(path), ".gif"):
		return "image/gif"
	case strings.HasSuffix(strings.ToLower(path), ".webp"):
		return "image/webp"
	case len(data) >= 4 && data[0] == 0 && data[1] == 0 && data[2] == 1 && data[3] == 0:
		return "image/x-icon"
	default:
		return http.DetectContentType(data)
	}
}

func normalizeIconHost(raw string) string {
	host := strings.TrimSpace(raw)
	if host == "" {
		return ""
	}
	if strings.Contains(host, "://") {
		if u, err := url.Parse(host); err == nil {
			host = u.Host
		}
	}
	host = strings.TrimSuffix(host, "/")
	host = strings.TrimSuffix(host, ".")
	if strings.ContainsAny(host, " \t\r\n") {
		return ""
	}
	return host
}

func truncateErr(s string, max int) string {
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return string(runes[:max])
}

const assetIconSigTTL = 7 * 24 * time.Hour

func (s *Server) iconSig(host string, exp int64) string {
	mac := hmac.New(sha256.New, s.jwtKey)
	mac.Write([]byte(host))
	mac.Write([]byte("|"))
	mac.Write([]byte(strconv.FormatInt(exp, 10)))
	return hex.EncodeToString(mac.Sum(nil))[:32]
}

func (s *Server) signedIconURL(host string) string {
	exp := time.Now().Add(assetIconSigTTL).Unix()
	return "/api/asset-icons/" + url.PathEscape(host) +
		"?exp=" + strconv.FormatInt(exp, 10) + "&sig=" + s.iconSig(host, exp)
}

func (s *Server) assetIconSigOK(host, expRaw, sig string) bool {
	exp, err := strconv.ParseInt(expRaw, 10, 64)
	if err != nil || exp < time.Now().Unix() || sig == "" {
		return false
	}
	return hmac.Equal([]byte(sig), []byte(s.iconSig(host, exp)))
}
