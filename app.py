"""
╔══════════════════════════════════════════════════════════════╗
║   ATLASINT — Global OSINT Intelligence Dashboard            ║
║   Real-time threats · Crypto · Conflicts · Drones           ║
║   Powered by open sources only — legitimate research        ║
╚══════════════════════════════════════════════════════════════╝
Run locally:
    streamlit run app.py

Deploy free:
    https://streamlit.io/cloud
"""

import streamlit as st
import httpx
import json
import hashlib
import re
import asyncio
import time
from datetime import datetime, timezone
from zoneinfo import ZoneInfo
from dataclasses import dataclass, field
from typing import Optional

# ─── Page config ─────────────────────────────────────────────────────────────

st.set_page_config(
    page_title="Atlasint — Global Intelligence",
    page_icon="🌐",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ─── Custom CSS (CNN Breaking News style) ────────────────────────────────────

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Courier+Prime:wght@400;700&display=swap');

html, body, [class*="css"] {
    background-color: #000 !important;
    color: #e0e0e0 !important;
    font-family: 'Courier Prime', 'Courier New', monospace !important;
}

/* Header */
.atlasint-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 12px 20px;
    background: #080808;
    border-bottom: 3px solid #cc0000;
    margin-bottom: 0;
}
.atlasint-logo {
    font-size: 28px;
    font-weight: 700;
    letter-spacing: 0.15em;
    color: #ffffff;
}
.atlasint-logo span { color: #cc0000; }
.live-badge {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    background: #cc0000;
    color: #fff;
    font-size: 11px;
    font-weight: 700;
    padding: 4px 10px;
    letter-spacing: 0.1em;
}

/* Ticker */
.ticker-container {
    background: #cc0000;
    overflow: hidden;
    padding: 6px 0;
    margin-bottom: 16px;
}
.ticker-text {
    white-space: nowrap;
    font-size: 11px;
    font-weight: 700;
    color: #fff;
    letter-spacing: 0.06em;
    animation: ticker-scroll 60s linear infinite;
    display: inline-block;
}
@keyframes ticker-scroll {
    0%   { transform: translateX(100vw); }
    100% { transform: translateX(-100%); }
}

/* Incident cards */
.incident-card {
    background: #080808;
    border: 1px solid #111;
    border-radius: 2px;
    padding: 12px 14px;
    margin-bottom: 8px;
    font-family: 'Courier New', monospace;
}
.incident-card.critical { border-left: 4px solid #cc0000; }
.incident-card.high     { border-left: 4px solid #e65100; }
.incident-card.medium   { border-left: 4px solid #444; }

.badge-critical { background:#cc0000; color:#fff; font-size:9px; font-weight:700; padding:2px 7px; letter-spacing:0.1em; }
.badge-high     { background:#e65100; color:#fff; font-size:9px; font-weight:700; padding:2px 7px; letter-spacing:0.1em; }
.badge-medium   { background:#333;    color:#aaa; font-size:9px; font-weight:700; padding:2px 7px; letter-spacing:0.1em; }

.inc-title  { font-size:13px; color:#ddd; line-height:1.5; margin:6px 0 4px; }
.inc-source { font-size:10px; color:#555; }
.inc-kw     { font-size:10px; color:#666; margin-top:4px; }
.inc-times  { font-size:10px; color:#555; margin-top:4px; }

/* Crypto */
.crypto-card {
    background: #080808;
    border: 1px solid #111;
    padding: 10px;
    text-align: center;
    border-radius: 2px;
}
.crypto-sym   { font-size:11px; color:#555; letter-spacing:0.1em; }
.crypto-price { font-size:15px; font-weight:700; color:#ddd; margin:3px 0; }
.crypto-up    { font-size:11px; color:#00c853; font-weight:700; }
.crypto-dn    { font-size:11px; color:#cc0000; font-weight:700; }

/* Sidebar */
.sidebar-title { font-size:10px; color:#555; letter-spacing:0.14em; font-weight:700; margin-bottom:8px; }
.clock-row { display:flex; justify-content:space-between; padding:4px 0; border-bottom:1px solid #0d0d0d; }
.clock-city { font-size:11px; color:#666; }
.clock-time { font-size:11px; color:#888; font-family:'Courier New',monospace; }

/* Stat boxes */
.stat-box {
    background: #080808;
    border: 1px solid #111;
    padding: 12px;
    text-align: center;
    border-radius: 2px;
}
.stat-val { font-size:24px; font-weight:700; }
.stat-lbl { font-size:9px; color:#555; letter-spacing:0.1em; margin-top:3px; }

/* Hide Streamlit default elements */
#MainMenu {visibility:hidden;}
footer    {visibility:hidden;}
header    {visibility:hidden;}
.block-container { padding-top: 0 !important; }
</style>
""", unsafe_allow_html=True)

# ─── Data structures ──────────────────────────────────────────────────────────

@dataclass
class Incident:
    id: str
    timestamp_utc: str
    source: str
    region: str
    title: str
    description: str
    url: str
    category: str
    level: str
    icon: str
    keywords: list
    confidence: float
    local_times: dict = field(default_factory=dict)
    linked_incidents: list = field(default_factory=list)

# ─── Zones ───────────────────────────────────────────────────────────────────

ZONES = {
    "Mexico City":  "America/Mexico_City",
    "New York":     "America/New_York",
    "London":       "Europe/London",
    "Paris":        "Europe/Paris",
    "Moscow":       "Europe/Moscow",
    "Dubai":        "Asia/Dubai",
    "Nairobi":      "Africa/Nairobi",
    "Lagos":        "Africa/Lagos",
    "Cairo":        "Africa/Cairo",
    "Baghdad":      "Asia/Baghdad",
    "Tel Aviv":     "Asia/Jerusalem",
    "Kabul":        "Asia/Kabul",
    "Delhi":        "Asia/Kolkata",
    "Tokyo":        "Asia/Tokyo",
    "Sydney":       "Australia/Sydney",
}

# ─── Feeds ───────────────────────────────────────────────────────────────────

FEEDS = [
    {"url": "https://feeds.bbci.co.uk/news/world/rss.xml",          "source": "BBC World",       "region": "Global"},
    {"url": "https://rss.dw.com/rdf/rss-en-all",                    "source": "Deutsche Welle",  "region": "Global"},
    {"url": "https://www.aljazeera.com/xml/rss/all.xml",            "source": "Al Jazeera",      "region": "Middle East"},
    {"url": "https://theintercept.com/feed/?rss",                    "source": "The Intercept",   "region": "Global"},
    {"url": "https://reliefweb.int/headlines/rss.xml",               "source": "ReliefWeb",       "region": "Africa/Crisis"},
    {"url": "https://www.africanews.com/feed/",                      "source": "Africa News",     "region": "Africa"},
    {"url": "https://www.infobae.com/feeds/rss/",                    "source": "Infobae",         "region": "LATAM"},
    {"url": "https://rss.nytimes.com/services/xml/rss/nyt/World.xml","source": "NY Times World",  "region": "Global"},
    {"url": "https://www.theguardian.com/world/rss",                 "source": "The Guardian",    "region": "Global"},
]

# ─── Threat categories ────────────────────────────────────────────────────────

CATEGORIES = {
    "armed_conflict": {
        "keywords": ["airstrike","bombardment","shelling","militia","combat",
                     "offensive","ceasefire","war","troops","invasion","siege"],
        "level": "CRITICAL", "icon": "⚔️"
    },
    "humanitarian_crisis": {
        "keywords": ["displaced","refugees","famine","humanitarian",
                     "starvation","refugee camp","aid workers","evacuation"],
        "level": "HIGH", "icon": "🚨"
    },
    "health_emergency": {
        "keywords": ["ebola","epidemic","outbreak","quarantine","pandemic",
                     "health emergency","mpox","cholera","virus alert"],
        "level": "HIGH", "icon": "🦠"
    },
    "aerial_activity": {
        "keywords": ["drone strike","uav attack","airspace violation",
                     "unauthorized flight","no-fly zone","missile launch",
                     "ballistic missile","cruise missile"],
        "level": "HIGH", "icon": "✈️"
    },
    "human_trafficking": {
        "keywords": ["human smuggling","human trafficking","missing migrants",
                     "clandestine crossing","migration route"],
        "level": "HIGH", "icon": "⚠️"
    },
    "infrastructure": {
        "keywords": ["pipeline attack","power grid attack","infrastructure sabotage",
                     "cyber attack","critical infrastructure","ransomware attack"],
        "level": "HIGH", "icon": "🏗️"
    },
    "terrorism": {
        "keywords": ["terrorist attack","suicide bombing","car bomb","atentado",
                     "explosive device","isis attack","al-qaeda","detonation"],
        "level": "CRITICAL", "icon": "💥"
    },
    "natural_disaster": {
        "keywords": ["earthquake","tsunami","flood","hurricane","volcano",
                     "wildfire","magnitude","richter","cyclone","tornado"],
        "level": "MEDIUM", "icon": "🌍"
    },
}

# ─── Classifier ───────────────────────────────────────────────────────────────

def classify(text: str):
    tl = text.lower()
    best, best_score, best_kw, best_lvl, best_icon = None, 0.0, [], "LOW", "📡"
    for cat, data in CATEGORIES.items():
        matches = [kw for kw in data["keywords"] if kw in tl]
        if matches:
            score = len(matches) / max(len(data["keywords"]), 1)
            if score > best_score:
                best_score, best, best_kw = score, cat, matches
                best_lvl, best_icon = data["level"], data["icon"]
    return best, min(best_score * 4, 1.0), best_kw, best_lvl, best_icon

# ─── Time helpers ─────────────────────────────────────────────────────────────

def get_world_times() -> dict:
    now_utc = datetime.now(timezone.utc)
    out = {}
    for city, tz in ZONES.items():
        try:
            local = now_utc.astimezone(ZoneInfo(tz))
            out[city] = local.strftime("%b %d  %H:%M")
        except Exception:
            out[city] = "N/A"
    return out

def local_times_for_incident() -> dict:
    now_utc = datetime.now(timezone.utc)
    key_zones = ["Mexico City","London","Cairo","Nairobi","Baghdad","Dubai","Delhi"]
    out = {}
    for city in key_zones:
        tz = ZONES.get(city)
        if tz:
            try:
                local = now_utc.astimezone(ZoneInfo(tz))
                out[city] = local.strftime("%H:%M %Z")
            except Exception:
                out[city] = "N/A"
    return out

# ─── Feed fetcher ─────────────────────────────────────────────────────────────

def clean_html(text: str) -> str:
    text = re.sub(r'<[^>]+>', '', text or '')
    for ent, rep in [('&amp;','&'),('&quot;','"'),('&#039;',"'"),('&lt;','<'),('&gt;','>')]:
        text = text.replace(ent, rep)
    return text.strip()

def parse_rss(xml: str, source: str, region: str) -> list:
    items = []
    for bloque in re.findall(r'<item>(.*?)</item>', xml, re.DOTALL)[:12]:
        t = re.search(r'<title>(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?</title>', bloque, re.DOTALL)
        l = re.search(r'<link>(.*?)</link>', bloque, re.DOTALL)
        d = re.search(r'<description>(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?</description>', bloque, re.DOTALL)
        if t:
            items.append({
                "title":  clean_html(t.group(1)),
                "url":    clean_html(l.group(1)) if l else "",
                "desc":   clean_html(d.group(1))[:400] if d else "",
                "source": source,
                "region": region,
            })
    return items

@st.cache_data(ttl=120)   # Cache 2 minutes
def fetch_all_feeds() -> list:
    headers = {"User-Agent": "Atlasint/1.0 (public-research)"}
    items = []
    for feed in FEEDS:
        try:
            r = httpx.get(feed["url"], headers=headers, timeout=12, follow_redirects=True)
            if r.status_code == 200:
                items += parse_rss(r.text, feed["source"], feed["region"])
        except Exception:
            pass
    return items

def process_items(raw_items: list) -> list[Incident]:
    seen = set()
    incidents = []
    for item in raw_items:
        text = f"{item['title']} {item['desc']}"
        uid  = hashlib.md5(text[:80].encode()).hexdigest()[:8].upper()
        if uid in seen:
            continue
        seen.add(uid)
        cat, conf, kws, lvl, icon = classify(text)
        if not cat or conf < 0.15:
            continue
        incidents.append(Incident(
            id=uid,
            timestamp_utc=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            source=item["source"],
            region=item["region"],
            title=item["title"][:200],
            description=item["desc"][:400],
            url=item["url"],
            category=cat,
            level=lvl,
            icon=icon,
            keywords=kws,
            confidence=round(conf, 2),
            local_times=local_times_for_incident(),
        ))
    return incidents

# ─── Crypto (CoinGecko free API) ──────────────────────────────────────────────

@st.cache_data(ttl=60)
def fetch_crypto() -> dict:
    try:
        url = "https://api.coingecko.com/api/v3/simple/price"
        params = {
            "ids": "bitcoin,ethereum,solana,ripple,binancecoin,dogecoin,cardano",
            "vs_currencies": "usd",
            "include_24hr_change": "true"
        }
        r = httpx.get(url, params=params, timeout=10)
        if r.status_code == 200:
            return r.json()
    except Exception:
        pass
    # Fallback static data
    return {
        "bitcoin":     {"usd": 103241, "usd_24h_change":  2.41},
        "ethereum":    {"usd":   2487, "usd_24h_change": -0.83},
        "solana":      {"usd":    172, "usd_24h_change":  1.21},
        "ripple":      {"usd":   2.31, "usd_24h_change":  3.10},
        "binancecoin": {"usd":    641, "usd_24h_change": -0.31},
        "dogecoin":    {"usd":  0.232, "usd_24h_change":  5.71},
        "cardano":     {"usd":   0.71, "usd_24h_change": -1.43},
    }

CRYPTO_MAP = {
    "bitcoin":"BTC","ethereum":"ETH","solana":"SOL",
    "ripple":"XRP","binancecoin":"BNB","dogecoin":"DOGE","cardano":"ADA"
}

# ─── UI components ────────────────────────────────────────────────────────────

def render_header():
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d  %H:%M:%S UTC")
    st.markdown(f"""
    <div class="atlasint-header">
      <div class="atlasint-logo">ATLAS<span>INT</span></div>
      <div style="display:flex;align-items:center;gap:16px;">
        <span class="live-badge">● LIVE</span>
        <span style="font-size:12px;color:#888;font-family:'Courier New',monospace;">{now_utc}</span>
      </div>
    </div>
    """, unsafe_allow_html=True)

def render_ticker(incidents: list):
    items = " &nbsp;&nbsp;&nbsp;·&nbsp;&nbsp;&nbsp; ".join(
        f"{i.icon} {i.level} · {i.title[:80]}" for i in incidents[:8]
    )
    st.markdown(f"""
    <div class="ticker-container">
      <span class="ticker-text">{items} &nbsp;&nbsp;&nbsp;·&nbsp;&nbsp;&nbsp; {items}</span>
    </div>
    """, unsafe_allow_html=True)

def render_crypto(data: dict):
    cols = st.columns(len(CRYPTO_MAP))
    for col, (coin_id, sym) in zip(cols, CRYPTO_MAP.items()):
        d = data.get(coin_id, {})
        price = d.get("usd", 0)
        chg   = d.get("usd_24h_change", 0)
        arrow = "▲" if chg >= 0 else "▼"
        color = "#00c853" if chg >= 0 else "#cc0000"
        price_str = f"${price:,.0f}" if price > 10 else f"${price:.3f}"
        with col:
            st.markdown(f"""
            <div class="crypto-card">
              <div class="crypto-sym">{sym}</div>
              <div class="crypto-price">{price_str}</div>
              <div style="font-size:11px;font-weight:700;color:{color};">{arrow} {abs(chg):.2f}%</div>
            </div>
            """, unsafe_allow_html=True)

def render_incident(inc: Incident):
    lvl_class = {"CRITICAL":"critical","HIGH":"high","MEDIUM":"medium"}.get(inc.level,"medium")
    badge_cls  = {"CRITICAL":"badge-critical","HIGH":"badge-high","MEDIUM":"badge-medium"}.get(inc.level,"badge-medium")
    times_str  = " &nbsp;|&nbsp; ".join(f"<b>{c}</b> {t}" for c,t in inc.local_times.items())
    kw_str     = " ".join(f"<code style='font-size:9px;background:#111;color:#555;padding:1px 4px;'>{k}</code>" for k in inc.keywords)
    url_link   = f' &nbsp;<a href="{inc.url}" target="_blank" style="color:#c00;font-size:10px;">→ source</a>' if inc.url else ""
    st.markdown(f"""
    <div class="incident-card {lvl_class}">
      <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
        <span class="{badge_cls}">{inc.level}</span>
        <span style="font-size:10px;color:#555;">{inc.icon} {inc.category.upper().replace('_',' ')}</span>
        <span style="font-size:10px;color:#444;margin-left:auto;">{inc.source} · {inc.region}{url_link}</span>
      </div>
      <div class="inc-title">{inc.title}</div>
      <div class="inc-times">⏰ {times_str}</div>
      <div class="inc-kw">{kw_str}</div>
      <div style="font-size:9px;color:#333;margin-top:4px;">ID: {inc.id} · {inc.timestamp_utc} · Confidence: {inc.confidence:.0%}</div>
    </div>
    """, unsafe_allow_html=True)

def render_sidebar(incidents: list):
    with st.sidebar:
        st.markdown("### 🌐 ATLASINT")
        st.markdown("---")

        # Stats
        crit = sum(1 for i in incidents if i.level=="CRITICAL")
        high = sum(1 for i in incidents if i.level=="HIGH")
        st.markdown("**GLOBAL STATUS**")
        c1, c2 = st.columns(2)
        c1.metric("🔴 Critical", crit)
        c2.metric("🟠 High", high)
        c1.metric("📊 Total", len(incidents))
        c2.metric("📡 Sources", len(FEEDS))

        st.markdown("---")

        # Category filter
        st.markdown("**FILTER BY CATEGORY**")
        cats = ["All"] + list({i.category for i in incidents})
        selected_cat = st.selectbox("Category", cats, label_visibility="collapsed")

        # Level filter
        st.markdown("**FILTER BY LEVEL**")
        selected_lvl = st.selectbox("Level", ["All","CRITICAL","HIGH","MEDIUM"],
                                    label_visibility="collapsed")

        # Search
        st.markdown("**SEARCH**")
        search = st.text_input("", placeholder="keyword, region, source...",
                               label_visibility="collapsed")

        st.markdown("---")

        # World clock
        st.markdown("**🕐 WORLD CLOCK**")
        times = get_world_times()
        for city, t in times.items():
            st.markdown(f"""
            <div class="clock-row">
              <span class="clock-city">{city}</span>
              <span class="clock-time">{t}</span>
            </div>""", unsafe_allow_html=True)

        st.markdown("---")
        st.markdown("""
        <div style="font-size:10px;color:#333;text-align:center;">
        ATLASINT v1.0<br>
        Open Source Intelligence<br>
        Public data only · Research use
        </div>""", unsafe_allow_html=True)

    return selected_cat, selected_lvl, search

# ─── Main app ─────────────────────────────────────────────────────────────────

def main():
    render_header()

    # Fetch data
    with st.spinner("🔍 Fetching global intelligence feeds..."):
        raw   = fetch_all_feeds()
        incidents = process_items(raw)

    # Ticker
    if incidents:
        render_ticker(incidents)

    # Sidebar filters
    selected_cat, selected_lvl, search = render_sidebar(incidents)

    # Apply filters
    filtered = incidents
    if selected_cat != "All":
        filtered = [i for i in filtered if i.category == selected_cat]
    if selected_lvl != "All":
        filtered = [i for i in filtered if i.level == selected_lvl]
    if search:
        sl = search.lower()
        filtered = [i for i in filtered
                    if sl in i.title.lower()
                    or sl in i.region.lower()
                    or sl in i.source.lower()
                    or any(sl in k for k in i.keywords)]

    # Sort: CRITICAL first, then HIGH
    order = {"CRITICAL":0,"HIGH":1,"MEDIUM":2}
    filtered.sort(key=lambda x: order.get(x.level, 3))

    # Crypto bar
    st.markdown("### 💹 CRYPTO INTELLIGENCE")
    crypto_data = fetch_crypto()
    render_crypto(crypto_data)

    st.markdown("---")

    # Feed
    col_main, col_stats = st.columns([3, 1])

    with col_main:
        st.markdown(f"### 📡 LIVE FEED — {len(filtered)} incident(s)")
        if not filtered:
            st.markdown("<div style='color:#333;font-size:12px;padding:20px;'>No incidents match current filters.</div>",
                        unsafe_allow_html=True)
        else:
            for inc in filtered:
                render_incident(inc)

    with col_stats:
        st.markdown("### 📊 BREAKDOWN")
        # By category
        cat_counts = {}
        for i in incidents:
            cat_counts[i.category] = cat_counts.get(i.category, 0) + 1
        for cat, count in sorted(cat_counts.items(), key=lambda x: -x[1]):
            label = cat.replace("_"," ").title()
            icon  = CATEGORIES.get(cat,{}).get("icon","📡")
            st.markdown(f"""
            <div style="display:flex;justify-content:space-between;padding:5px 0;border-bottom:1px solid #111;">
              <span style="font-size:11px;color:#666;">{icon} {label}</span>
              <span style="font-size:11px;color:#999;font-weight:700;">{count}</span>
            </div>""", unsafe_allow_html=True)

        st.markdown("---")
        # Export
        st.markdown("### 💾 EXPORT")
        if st.button("📄 Export JSON Report"):
            report = {
                "generated_utc": datetime.now(timezone.utc).isoformat(),
                "total": len(incidents),
                "incidents": [vars(i) for i in incidents]
            }
            st.download_button(
                "⬇️ Download Report",
                data=json.dumps(report, indent=2, ensure_ascii=False),
                file_name=f"atlasint_{datetime.now().strftime('%Y%m%d_%H%M')}.json",
                mime="application/json"
            )

    # Auto-refresh
    st.markdown("---")
    st.markdown("""
    <div style="text-align:center;font-size:10px;color:#333;font-family:'Courier New',monospace;">
    ATLASINT · Global OSINT Intelligence Platform · Public open-source data only ·
    Refreshes every 2 minutes
    </div>""", unsafe_allow_html=True)

    # Auto-refresh every 2 minutes
    time.sleep(0.1)
    st.markdown("""
    <script>
    setTimeout(function(){ window.location.reload(); }, 120000);
    </script>""", unsafe_allow_html=True)

if __name__ == "__main__":
    main()


