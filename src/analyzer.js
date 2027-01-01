/*
 * QR Code Security Checker — Analysis Engine (v2.0)
 * Pure, zero-network, browser & Node.js compatible analysis module.
 * Performs content classification, credential masking, embedded-link extraction,
 * heuristic risk scoring, EMVCo QR TLV/CRC parsing, and defanged IOC formatting.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.QRAnalyzer = factory();
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const MAX_SCORE = 100;
  const MAX_PHISHING_POINTS = 20;

  const DANGEROUS_SCHEMES = new Set([
    'javascript', 'vbscript', 'data', 'file', 'blob', 'filesystem', 'livescript'
  ]);

  const PAYMENT_SCHEMES = new Set([
    'upi', 'bitcoin', 'ethereum', 'litecoin', 'dogecoin', 'solana',
    'tron', 'monero', 'payto', 'bank', 'pay', 'bch', 'xrp'
  ]);

  const APP_LINK_SCHEMES = new Set([
    'intent', 'market', 'itms-apps', 'itms', 'fb', 'fbapi', 'instagram',
    'whatsapp', 'tg', 'telegram', 'discord', 'slack', 'zoommtg', 'zoomus',
    'shortcuts', 'workflow', 'spotify', 'snssdk1233', 'twitter', 'linkedin',
    'easypaisa', 'jazzcash', 'paytm', 'phonepe', 'gpay'
  ]);

  const EXECUTABLE_EXTENSIONS = [
    '.apk', '.aab', '.xapk', '.exe', '.msi', '.msp', '.bat', '.cmd', '.com',
    '.scr', '.pif', '.ps1', '.psm1', '.vbs', '.vbe', '.jse', '.wsf', '.wsh',
    '.hta', '.sh', '.bash', '.dmg', '.pkg', '.app', '.deb', '.rpm', '.jar',
    '.appimage', '.run', '.iso', '.img', '.dll', '.sys', '.reg', '.lnk', '.elf'
  ];

  const URL_SHORTENERS = new Set([
    'bit.ly', 'bitly.com', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd',
    'buff.ly', 'rb.gy', 'cutt.ly', 'shorturl.at', 'rebrand.ly', 'bl.ink',
    'tiny.cc', 'v.gd', 'qr.ae', 's.id', 'clck.ru', 'lnkd.in', 'youtu.be',
    'short.io', 't.ly', 'trib.al', 'adf.ly', 'bc.vc', 'shrtco.de', 'snip.ly',
    'soo.gd', 'x.co', '0rz.tw', 'chilp.it', 'ity.im', 'q.gs', 'po.st', 'u.to'
  ]);

  const RISKY_TLDS = new Set([
    'xyz', 'top', 'click', 'tk', 'ml', 'ga', 'cf', 'gq', 'zip', 'mov',
    'loan', 'work', 'support', 'info', 'icu', 'buzz', 'rest', 'shop',
    'online', 'site', 'live', 'fit', 'kim', 'pw', 'cc', 'ws', 'surf',
    'gq', 'monster', 'quest', 'cfd', 'sbs', 'vip', 'win', 'bid', 'party',
    'stream', 'racing', 'review', 'download', 'gdn', 'mom', 'ru', 'cn'
  ]);

  const MULTI_PART_TLDS = new Set([
    'co.uk', 'org.uk', 'gov.uk', 'ac.uk', 'com.au', 'net.au', 'org.au',
    'edu.au', 'com.pk', 'net.pk', 'org.pk', 'edu.pk', 'gov.pk', 'com.br',
    'co.in', 'gov.in', 'ac.in', 'co.jp', 'ne.jp', 'co.nz', 'co.za',
    'com.sg', 'com.my', 'com.cn', 'com.tr', 'com.ae', 'co.id'
  ]);

  const PHISHING_KEYWORDS = [
    'login', 'log-in', 'signin', 'sign-in', 'verify', 'verification',
    'secure', 'security', 'account', 'update', 'password', 'passwd',
    'confirm', 'wallet', 'suspend', 'suspended', 'locked', 'unlock',
    'urgent', 'alert', 'billing', 'refund', 'bonus', 'claim', 'prize',
    'winner', 'otp', 'kyc', 'reset', 'recover', 'webscr', 'banking',
    'authenticate', 'validation', 'invoice', 'payroll', 'expire', 'expired',
    'reactivate', 'reward', 'giveaway', 'airdrop', 'freegift', 'support-desk'
  ];

  const REDIRECT_PARAMS = new Set([
    'redirect', 'redirect_uri', 'redirect_url', 'url', 'next', 'dest',
    'destination', 'goto', 'return', 'return_to', 'return_url', 'continue',
    'target', 'forward', 'fwd', 'out', 'link', 'callback', 'r', 'u', 'ref_url'
  ]);

  const SENSITIVE_QUERY_PARAMS = new Set([
    'password', 'passwd', 'pwd', 'pass', 'secret', 'token', 'access_token',
    'refresh_token', 'id_token', 'api_key', 'apikey', 'auth', 'authorization',
    'otp', 'pin', 'cvv', 'cvc', 'key', 'private_key', 'session', 'sessionid',
    'sid', 'phpsessid', 'wifi_pass', 'psk', 'passphrase'
  ]);

  // Targeted brands mapped to their legitimate registrable domains
  const BRANDS = [
    { name: 'PayPal', token: 'paypal', domains: ['paypal.com', 'paypal.me', 'paypalobjects.com'] },
    { name: 'Google', token: 'google', domains: ['google.com', 'google.com.pk', 'google.co.uk', 'googleapis.com', 'googleusercontent.com', 'goo.gl'] },
    { name: 'Apple', token: 'apple', domains: ['apple.com', 'icloud.com', 'me.com'], falsePositives: ['pineapple', 'snapple', 'crabapple', 'grapple', 'dapple', 'appletree', 'applepie', 'applejack', 'chapel', 'scrapple', 'mayapple'] },
    { name: 'Microsoft', token: 'microsoft', domains: ['microsoft.com', 'microsoftonline.com', 'live.com', 'outlook.com', 'office.com', 'azure.com', 'windows.com'] },
    { name: 'Amazon', token: 'amazon', domains: ['amazon.com', 'amazon.co.uk', 'amazon.de', 'amazon.ae', 'amazon.in', 'amazonaws.com', 'amzn.to'] },
    { name: 'Facebook', token: 'facebook', domains: ['facebook.com', 'fb.com', 'fb.me', 'messenger.com'] },
    { name: 'Instagram', token: 'instagram', domains: ['instagram.com', 'instagr.am'] },
    { name: 'WhatsApp', token: 'whatsapp', domains: ['whatsapp.com', 'wa.me'] },
    { name: 'Netflix', token: 'netflix', domains: ['netflix.com', 'nflxext.com'] },
    { name: 'YouTube', token: 'youtube', domains: ['youtube.com', 'youtu.be'] },
    { name: 'LinkedIn', token: 'linkedin', domains: ['linkedin.com', 'lnkd.in'] },
    { name: 'Telegram', token: 'telegram', domains: ['telegram.org', 't.me'] },
    { name: 'GitHub', token: 'github', domains: ['github.com', 'github.io', 'githubusercontent.com'] },
    { name: 'Dropbox', token: 'dropbox', domains: ['dropbox.com', 'db.tt'] },
    { name: 'Binance', token: 'binance', domains: ['binance.com', 'binance.us', 'binance.me'] },
    { name: 'Coinbase', token: 'coinbase', domains: ['coinbase.com'] },
    { name: 'Easypaisa', token: 'easypaisa', domains: ['easypaisa.com.pk'] },
    { name: 'JazzCash', token: 'jazzcash', domains: ['jazzcash.com.pk'] },
    { name: 'SadaPay', token: 'sadapay', domains: ['sadapay.pk'] },
    { name: 'NayaPay', token: 'nayapay', domains: ['nayapay.com'] },
    { name: 'HBL', token: 'hblbank', domains: ['hbl.com', 'hblkonnect.com'] },
    { name: 'Meezan Bank', token: 'meezanbank', domains: ['meezanbank.com'] },
    { name: 'UBL', token: 'ubldigital', domains: ['ubldigital.com'] },
    { name: 'Chase', token: 'chase', domains: ['chase.com'], falsePositives: ['purchase', 'showcase', 'staircase', 'briefcase', 'suitcase', 'enclose', 'bookcase'] },
    { name: 'DHL', token: 'dhl', domains: ['dhl.com'], exactLabelOnly: true },
    { name: 'FedEx', token: 'fedex', domains: ['fedex.com'] },
    { name: 'Steam', token: 'steam', domains: ['steampowered.com', 'steamcommunity.com', 'steamstatic.com'], falsePositives: ['upstream', 'downstream', 'mainstream', 'livestream', 'steamer', 'steamship', 'steamy', 'stream'] },
    { name: 'Adobe', token: 'adobe', domains: ['adobe.com', 'adobe.io'] },
    { name: 'Stripe', token: 'stripe', domains: ['stripe.com'], falsePositives: ['striped', 'stripes', 'pinstripe'] },
    { name: 'Discord', token: 'discord', domains: ['discord.com', 'discord.gg', 'discordapp.com'] }
  ];

  // Visual confusable / leetspeak map for brand imitation checks
  const LEET_MAP = {
    '0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's', '6': 'g',
    '7': 't', '8': 'b', '9': 'g', '@': 'a', '$': 's', '!': 'i'
  };

  // Cyrillic / Greek confusable detection map (for look-alike characters rule)
  const CONFUSABLE_UNICODE_RE = /[\u0370-\u03FF\u0400-\u04FF\u0500-\u052F\u2160-\u217F\uFF01-\uFF5E]/;

  const CURRENCY_CODES = {
    '586': 'PKR', '840': 'USD', '978': 'EUR', '826': 'GBP',
    '356': 'INR', '784': 'AED', '682': 'SAR', '156': 'CNY', '702': 'SGD'
  };

  function stripControlChars(str) {
    // Strip ASCII control characters (except \n, \r, \t when desired)
    return String(str == null ? '' : str).replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '');
  }

  function normalizeForBrandCheck(label) {
    let s = label.toLowerCase();
    s = s.replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/cl/g, 'd');
    let out = '';
    for (let i = 0; i < s.length; i++) {
      const ch = s[i];
      out += LEET_MAP[ch] !== undefined ? LEET_MAP[ch] : ch;
    }
    return out;
  }

  function getRegistrableDomain(hostname) {
    const clean = hostname.toLowerCase().replace(/\.+$/, '');
    const parts = clean.split('.').filter(Boolean);
    if (parts.length <= 2) return clean;
    const lastTwo = parts.slice(-2).join('.');
    if (MULTI_PART_TLDS.has(lastTwo) && parts.length >= 3) {
      return parts.slice(-3).join('.');
    }
    return lastTwo;
  }

  function isIpAddress(host) {
    if (!host) return { isIp: false };
    const clean = host.replace(/^\[|\]$/g, '').trim();

    // Standard IPv4
    if (/^(\d{1,3}\.){3}\d{1,3}$/.test(clean)) {
      const octets = clean.split('.').map(Number);
      if (octets.every(o => o >= 0 && o <= 255)) {
        return { isIp: true, kind: 'IPv4' };
      }
    }
    // IPv6 (with brackets or colons)
    if (clean.includes(':') && /^[0-9a-fA-F:.\[\]]+$/.test(clean)) {
      return { isIp: true, kind: 'IPv6' };
    }
    // Decimal integer IP (e.g., 2130706433)
    if (/^\d{8,10}$/.test(clean)) {
      const n = Number(clean);
      if (n >= 0 && n <= 4294967295) {
        return { isIp: true, kind: 'Decimal-encoded IP' };
      }
    }
    // Hexadecimal IP (e.g., 0x7f000001 or 0x7f.0x0.0x0.0x1)
    if (/^0x[0-9a-fA-F]{1,8}(\.0x[0-9a-fA-F]{1,2}){0,3}$/i.test(clean)) {
      return { isIp: true, kind: 'Hex-encoded IP' };
    }
    return { isIp: false };
  }

  const BARE_URL_LOCAL_TLD_RE = /^(?:www\.|(?:[a-z0-9-]+\.)+(?:com|org|net|edu|gov|io|co|uk|pk|info|biz|xyz|me|app|dev|online|site|top|bank|shop|ru|cn)$|(\d{1,3}\.){3}\d{1,3}$)/i;

  function isEmailAddress(text) {
    const t = text.trim();
    if (!/^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/.test(t)) return false;
    const localPart = t.split('@')[0];
    // Prevent domain-like prefixes (e.g. google.com@evil.com or 192.168.1.1@evil.com) from being misclassified as email
    if (BARE_URL_LOCAL_TLD_RE.test(localPart)) return false;
    return true;
  }

  function looksLikeBareUrl(text) {
    const t = text.trim();
    if (!t || /\s/.test(t)) return false;
    // Exclude plain emails
    if (isEmailAddress(t)) return false;
    // Already has a scheme
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(t)) return false;
    // Starts with // protocol-relative
    if (t.startsWith('//')) return true;
    // Bare URL with @ trick like google.com@evil.com
    if (/^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?::\d+)?@[^\s/]+/.test(t)) return true;
    // Bare IPv4 with optional port/path/query
    if (/^(\d{1,3}\.){3}\d{1,3}(:\d+)?([/?#].*)?$/.test(t)) return true;
    // Bare domain with valid TLD and optional path/port
    if (/^([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}(:\d+)?([/?#].*)?$/.test(t)) return true;
    // Bare punycode domain
    if (/^xn--[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)+([/?#].*)?$/i.test(t)) return true;
    return false;
  }

  function looksLikeMalformedUrl(text) {
    const t = text.trim();
    if (/^ht{1,4}ps?:(\/[^/]|\\|[^/])/i.test(t)) return true;
    if (/^h[tx]{1,2}ps?:\/\//i.test(t) && !/^https?:\/\//i.test(t)) return true;
    if (/^(https?|ftp):\/\/\s*$/i.test(t)) return true;
    if (/^(https?|ftp):\/\/[^/?#]*[\s<>"{}|\\^`]/i.test(t)) return true;
    if (/^https?:\/\/\.\./i.test(t) || /^https?:\/\/\.([/?#]|$)/i.test(t)) return true;
    return false;
  }

  function defangUrl(text) {
    if (!text) return '';
    return String(text)
      .replace(/^https:\/\//i, 'hxxps://')
      .replace(/^http:\/\//i, 'hxxp://')
      .replace(/\bhttps:\/\//gi, 'hxxps://')
      .replace(/\bhttp:\/\//gi, 'hxxp://')
      .replace(/\.([a-zA-Z]{2,})(\b|\/|\?|#|:|$)/g, '[.]$1$2');
  }

  function maskPasswordValue(val) {
    if (!val) return '';
    return '••••••••';
  }

  function maskUrlSecrets(rawUrl) {
    let masked = rawUrl;
    let maskedCount = 0;

    // Mask userinfo password: scheme://user:pass@host
    masked = masked.replace(/^([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)([^/@:\s]+):([^/@\s]+)@/, function (_, sch, user, pass) {
      maskedCount++;
      return sch + user + ':' + maskPasswordValue(pass) + '@';
    });

    // Mask sensitive query parameters
    masked = masked.replace(/([?&#])([^=&#\s]+)=([^&#\s]*)/g, function (full, sep, key, val) {
      if (val && SENSITIVE_QUERY_PARAMS.has(key.toLowerCase())) {
        maskedCount++;
        return sep + key + '=' + maskPasswordValue(val);
      }
      return full;
    });

    return { masked, maskedCount };
  }

  function maskWifiPassword(rawWifi) {
    let maskedCount = 0;
    const masked = rawWifi.replace(/((?:^|;)P:)((?:\\.|[^;])*)/gi, function (full, prefix, val) {
      if (val.length > 0) {
        maskedCount++;
        return prefix + '••••••••';
      }
      return full;
    });
    return { masked, maskedCount };
  }

  function maskTextSecrets(raw) {
    let out = raw;
    let maskedCount = 0;

    if (/^WIFI:/i.test(out)) {
      const res = maskWifiPassword(out);
      return { masked: res.masked, maskedCount: res.maskedCount };
    }

    // Mask passwords inside URLs within the text
    out = out.replace(/([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)([^/@:\s]+):([^/@\s]+)@/g, function (_, sch, user, pass) {
      maskedCount++;
      return sch + user + ':' + maskPasswordValue(pass) + '@';
    });

    out = out.replace(/([?&#])([^=&#\s]+)=([^&#\s]*)/g, function (full, sep, key, val) {
      if (val && SENSITIVE_QUERY_PARAMS.has(key.toLowerCase())) {
        maskedCount++;
        return sep + key + '=' + maskPasswordValue(val);
      }
      return full;
    });

    // Mask MECARD / VCARD style password hints if any (also bare
    // "token=…" / "otp: …" labels, e.g. inside an SMS or mailto body)
    out = out.replace(/(password|passwd|pwd|pass|access_token|refresh_token|token|secret|api_key|apikey|otp)\s*[:=]\s*([^\s;&,]+)/gi, function (full, label, val) {
      if (val === '••••••••') return full;
      maskedCount++;
      return label + '=' + maskPasswordValue(val);
    });

    return { masked: out, maskedCount };
  }

  function parseWifiFields(raw) {
    const body = raw.replace(/^WIFI:/i, '');
    const fields = { type: '', ssid: '', passwordLength: 0, hasPassword: false, hidden: false };
    // Tokenize respecting escaped semicolons/colons/backslashes
    const tokens = [];
    let current = '';
    for (let i = 0; i < body.length; i++) {
      if (body[i] === '\\' && i + 1 < body.length) {
        current += body[i + 1];
        i++;
      } else if (body[i] === ';') {
        if (current) tokens.push(current);
        current = '';
      } else {
        current += body[i];
      }
    }
    if (current) tokens.push(current);

    for (const token of tokens) {
      const colonIdx = token.indexOf(':');
      if (colonIdx === -1) continue;
      const key = token.slice(0, colonIdx).toUpperCase();
      const val = token.slice(colonIdx + 1);
      if (key === 'T') fields.type = val.toUpperCase();
      if (key === 'S') fields.ssid = val;
      if (key === 'P') {
        fields.hasPassword = val.length > 0;
        fields.passwordLength = val.length;
      }
      if (key === 'H') fields.hidden = val.toLowerCase() === 'true';
    }
    return fields;
  }

  // CRC-16/CCITT-FALSE used by EMVCo Merchant-Presented QR Codes
  function computeCrc16Ccitt(str) {
    let crc = 0xFFFF;
    for (let i = 0; i < str.length; i++) {
      crc ^= str.charCodeAt(i) << 8;
      for (let j = 0; j < 8; j++) {
        if ((crc & 0x8000) !== 0) {
          crc = ((crc << 1) ^ 0x1021) & 0xFFFF;
        } else {
          crc = (crc << 1) & 0xFFFF;
        }
      }
    }
    return crc.toString(16).toUpperCase().padStart(4, '0');
  }

  function parseEmvQr(raw) {
    const tags = {};
    let idx = 0;
    let validStructure = true;
    while (idx + 4 <= raw.length) {
      const id = raw.slice(idx, idx + 2);
      const lenStr = raw.slice(idx + 2, idx + 4);
      if (!/^\d{2}$/.test(id) || !/^\d{2}$/.test(lenStr)) {
        validStructure = false;
        break;
      }
      const len = parseInt(lenStr, 10);
      if (idx + 4 + len > raw.length) {
        validStructure = false;
        break;
      }
      const val = raw.slice(idx + 4, idx + 4 + len);
      tags[id] = val;
      idx += 4 + len;
    }

    let crcValid = null;
    if (tags['63'] && raw.length >= 8) {
      const payloadWithoutCrc = raw.slice(0, raw.length - 4);
      const expected = computeCrc16Ccitt(payloadWithoutCrc);
      crcValid = expected === tags['63'].toUpperCase();
    }

    const currencyCode = tags['53'] || '';
    return {
      validStructure,
      formatIndicator: tags['00'] || '',
      initiationMethod: tags['01'] === '11' ? 'Static QR' : tags['01'] === '12' ? 'Dynamic QR' : (tags['01'] || 'Unknown'),
      merchantName: tags['59'] || '',
      merchantCity: tags['60'] || '',
      country: tags['58'] || '',
      currency: CURRENCY_CODES[currencyCode] || currencyCode || '',
      amount: tags['54'] || '',
      crcTag: tags['63'] || '',
      crcValid
    };
  }

  function extractEmbeddedUrls(text) {
    const found = new Set();
    // Match explicit http(s) / ftp / javascript / data URLs
    const schemeRe = /(?:https?|ftp|javascript|data|file):\/\/[^\s"'<>);]+|(?:javascript|data):[^\s"'<>)]+/gi;
    let m;
    while ((m = schemeRe.exec(text)) !== null) {
      found.add(m[0].replace(/[.,;]+$/, ''));
    }
    // Match URL: lines in vCard/MECARD
    const vcardUrlRe = /^(?:URL|ITEM\d+\.URL)(?:;[^:]*)?:(.+)$/gim;
    while ((m = vcardUrlRe.exec(text)) !== null) {
      const candidate = m[1].trim();
      if (candidate) found.add(candidate);
    }
    // Match bare shortener domains (e.g., bit.ly/abc)
    const bareRe = /\b(?:[a-zA-Z0-9-]+\.)+(?:ly|co|com|net|org|xyz|top|tk|ml|ga|cf|gq|io|me|pk|uk|info|click|cc|gg|tv)\/[^\s"'<>);]+/gi;
    while ((m = bareRe.exec(text)) !== null) {
      const val = m[0].replace(/[.,;]+$/, '');
      if (![...found].some(existing => existing.includes(val))) {
        found.add(val);
      }
    }
    return [...found];
  }

  function checkBrandImitation(hostname) {
    if (!hostname) return null;
    const cleanHost = hostname.toLowerCase().replace(/\.+$/, '');
    const regDomain = getRegistrableDomain(cleanHost);
    const labels = cleanHost.split('.');
    // Remove TLD portion when checking substrings inside domain labels
    const regParts = regDomain.split('.');
    const nonTldHost = labels.slice(0, Math.max(1, labels.length - (regParts.length - 1))).join('.');
    const normalizedLabels = labels.slice(0, -1).map(normalizeForBrandCheck);
    const normalizedJoined = normalizedLabels.join('.');

    for (const brand of BRANDS) {
      // Allow official domains and their legitimate subdomains
      const isOfficial = brand.domains.some(d => cleanHost === d || cleanHost.endsWith('.' + d));
      if (isOfficial) continue;

      // Check benign English false positives
      if (brand.falsePositives && brand.falsePositives.some(fp => normalizedJoined.includes(fp))) {
        // Only skip if the brand token doesn't appear separately outside the benign word
        const stripped = brand.falsePositives.reduce((acc, fp) => acc.split(fp).join(''), normalizedJoined);
        if (!stripped.includes(brand.token)) continue;
      }

      if (brand.exactLabelOnly) {
        if (normalizedLabels.some(lbl => lbl === brand.token || lbl.startsWith(brand.token + '-') || lbl.endsWith('-' + brand.token))) {
          return { brand: brand.name, official: brand.domains[0] };
        }
        continue;
      }

      if (normalizedJoined.includes(brand.token) || nonTldHost.toLowerCase().includes(brand.token)) {
        return { brand: brand.name, official: brand.domains[0] };
      }
    }
    return null;
  }

  function analyzeUrl(rawUrl, options) {
    const opts = options || {};
    const rules = [];
    const addRule = (id, title, points, reason, evidence) => {
      rules.push({ id, title, points, reason, evidence: evidence || '' });
    };

    const trimmed = stripControlChars(rawUrl).trim();
    const hasExplicitScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed);
    const schemeMatch = hasExplicitScheme ? trimmed.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):/) : null;
    const scheme = schemeMatch ? schemeMatch[1].toLowerCase() : '';

    // 1. Dangerous schemes: javascript, data, file, vbscript, blob
    if (hasExplicitScheme && DANGEROUS_SCHEMES.has(scheme)) {
      addRule(
        'dangerous_scheme',
        'Script, data or file link',
        80,
        `Uses the dangerous "${scheme}:" scheme which can execute code or expose local content.`,
        `${scheme}:`
      );
      return {
        type: 'Dangerous URI',
        scheme: scheme + ':',
        host: '',
        realHost: '',
        port: '',
        path: '',
        query: '',
        fragment: '',
        hasCredentials: false,
        rules
      };
    }

    // 2. Payment schemes
    if (hasExplicitScheme && PAYMENT_SCHEMES.has(scheme)) {
      addRule(
        'payment_uri',
        'Payment request',
        40,
        `Triggers a direct "${scheme}:" payment transfer. Verify the recipient address and amount before approving.`,
        `${scheme}:`
      );
      return {
        type: 'Payment',
        scheme: scheme + ':',
        host: '',
        realHost: '',
        port: '',
        path: trimmed.slice(scheme.length + 1),
        query: '',
        fragment: '',
        hasCredentials: false,
        rules
      };
    }

    // 3. App deep links
    if (hasExplicitScheme && APP_LINK_SCHEMES.has(scheme)) {
      addRule(
        'app_link',
        'App deep link',
        30,
        `Opens an external mobile or desktop app via the "${scheme}:" scheme, which can trigger unintended actions.`,
        `${scheme}:`
      );
      return {
        type: 'App Link',
        scheme: scheme + ':',
        host: '',
        realHost: '',
        port: '',
        path: trimmed.slice(scheme.length + 1),
        query: '',
        fragment: '',
        hasCredentials: false,
        rules
      };
    }

    // 4. Malformed URL check
    if (looksLikeMalformedUrl(trimmed)) {
      addRule(
        'malformed_url',
        'Malformed address',
        40,
        'The web address is syntactically invalid or intentionally obfuscated.',
        trimmed.slice(0, 80)
      );
      return {
        type: 'Web Link',
        scheme: scheme ? scheme + ':' : '(malformed)',
        host: '',
        realHost: '',
        port: '',
        path: '',
        query: '',
        fragment: '',
        hasCredentials: false,
        rules
      };
    }

    // Prepare candidate URL for parsing
    let parseCandidate = trimmed;
    let implicitScheme = false;
    if (trimmed.startsWith('//')) {
      parseCandidate = 'https:' + trimmed;
      implicitScheme = true;
    } else if (!hasExplicitScheme) {
      parseCandidate = 'https://' + trimmed;
      implicitScheme = true;
    }

    let parsed;
    try {
      parsed = new URL(parseCandidate);
    } catch (_) {
      addRule(
        'malformed_url',
        'Malformed address',
        40,
        'The URL could not be parsed cleanly — attackers sometimes use broken syntax to trick scanners.',
        trimmed.slice(0, 80)
      );
      return {
        type: 'Web Link',
        scheme: scheme ? scheme + ':' : '(unknown)',
        host: '',
        realHost: '',
        port: '',
        path: '',
        query: '',
        fragment: '',
        hasCredentials: false,
        rules
      };
    }

    const effectiveScheme = implicitScheme ? '' : parsed.protocol.replace(/:$/, '').toLowerCase();
    // Extract raw authority segment to catch @ tricks reliably
    const withoutScheme = trimmed.replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//, '').replace(/^\/\//, '');
    const authority = withoutScheme.split(/[/?#]/)[0];
    const hasAtTrick = authority.includes('@');
    const hostname = parsed.hostname.toLowerCase();
    const rawHostDisplay = hostname.replace(/^\[|\]$/g, '');
    const hasCredentials = Boolean(parsed.username || parsed.password);

    // Check raw hostname for non-ASCII / confusable chars before URL punycode conversion
    const rawHostPart = hasAtTrick ? authority.split('@').pop() : authority;
    const rawHostNoPort = rawHostPart.replace(/:\d+$/, '');

    // No HTTPS (only penalize explicit http://)
    if (effectiveScheme === 'http') {
      addRule(
        'no_https',
        'No HTTPS encryption',
        20,
        'Uses unencrypted HTTP. Data entered on this site can be intercepted or altered in transit.',
        'http://'
      );
    } else if (effectiveScheme === 'ftp') {
      addRule(
        'no_https',
        'Insecure FTP protocol',
        20,
        'Uses unencrypted FTP instead of a secure protocol.',
        'ftp://'
      );
    }

    // "@" trick (authority spoofing)
    if (hasAtTrick) {
      const rawFakePart = authority.slice(0, authority.lastIndexOf('@'));
      // The fake part can be user:password — never echo the password
      // into the finding, history storage, or an exported report.
      const fakePart = rawFakePart.includes(':')
        ? rawFakePart.slice(0, rawFakePart.indexOf(':') + 1) + maskPasswordValue(rawFakePart.slice(rawFakePart.indexOf(':') + 1))
        : rawFakePart;
      const realPart = authority.slice(authority.lastIndexOf('@') + 1);
      addRule(
        'at_trick',
        '"@" address trick',
        50,
        `Text before "@" (${fakePart}) is treated as a username and ignored by browsers. The real destination is ${realPart || hostname}.`,
        `${fakePart}@${realPart}`
      );
    }

    // Look-alike Unicode characters (check raw host before punycode normalization)
    const hasNonAsciiHost = /[^\x00-\x7F]/.test(rawHostNoPort) || CONFUSABLE_UNICODE_RE.test(rawHostNoPort);
    const hasPunycode = hostname.split('.').some(lbl => lbl.startsWith('xn--'));
    if (hasNonAsciiHost) {
      addRule(
        'lookalike_chars',
        'Look-alike characters',
        25,
        'Domain contains non-ASCII Unicode characters that may imitate a trusted website (homograph attack).',
        rawHostNoPort
      );
    }
    if (hasPunycode) {
      addRule(
        'punycode',
        'Punycode domain',
        30,
        'Domain uses "xn--" Punycode encoding, often used to disguise look-alike internationalized phishing domains.',
        hostname
      );
    }

    // IP address used as host
    const rawIpCheck = isIpAddress(rawHostNoPort);
    const ipCheck = rawIpCheck.isIp ? rawIpCheck : isIpAddress(hostname);
    if (ipCheck.isIp) {
      addRule(
        'ip_host',
        'IP address used as host',
        35,
        `Uses a raw ${ipCheck.kind} address instead of a domain name. Legitimate services rarely ask users to log in via an IP.`,
        rawHostDisplay
      );
    }

    // Brand imitation
    const brandHit = checkBrandImitation(hostname);
    if (brandHit) {
      addRule(
        'brand_imitation',
        'Possible brand imitation',
        50,
        `Contains or mimics "${brandHit.brand}" but is not the official domain (${brandHit.official}).`,
        hostname
      );
    }

    // Shortened link
    const regDomain = getRegistrableDomain(hostname);
    if (URL_SHORTENERS.has(hostname) || URL_SHORTENERS.has(regDomain)) {
      addRule(
        'short_link',
        'Shortened link',
        25,
        'Uses a URL shortener that hides the true final destination until opened.',
        hostname
      );
    }

    // Risky TLD
    const tld = hostname.includes('.') ? hostname.split('.').pop() : '';
    if (!ipCheck.isIp && tld && RISKY_TLDS.has(tld)) {
      addRule(
        'risky_tld',
        'Risky domain ending',
        15,
        `The ".${tld}" domain ending is frequently used in low-cost phishing and spam campaigns.`,
        `.${tld}`
      );
    }

    // Many subdomains
    if (!ipCheck.isIp) {
      const hostNoWww = hostname.replace(/^www\./, '');
      const labels = hostNoWww.split('.').filter(Boolean);
      const lastTwo = labels.slice(-2).join('.');
      const baseCount = MULTI_PART_TLDS.has(lastTwo) ? 3 : 2;
      const subdomainCount = Math.max(0, labels.length - baseCount);
      if (subdomainCount >= 3) {
        addRule(
          'many_subdomains',
          'Many subdomains',
          15,
          `Has ${subdomainCount} subdomains, which attackers use to bury the real domain name off-screen.`,
          hostname
        );
      }
    }

    // Odd port
    if (parsed.port && parsed.port !== '80' && parsed.port !== '443') {
      addRule(
        'odd_port',
        'Non-standard port',
        15,
        `Connects on port ${parsed.port} instead of standard web ports (80/443).`,
        `:${parsed.port}`
      );
    }

    // Executable / risky download extension
    const lowerPath = parsed.pathname.toLowerCase();
    const matchedExt = EXECUTABLE_EXTENSIONS.find(ext => lowerPath.endsWith(ext));
    if (matchedExt) {
      addRule(
        'program_download',
        'Program / installer download',
        50,
        `Links directly to a "${matchedExt}" executable or installer file, which could contain malware.`,
        matchedExt
      );
    }

    // Redirect parameters
    let redirectHit = null;
    for (const [k, v] of parsed.searchParams.entries()) {
      const key = k.toLowerCase();
      const val = v.trim().toLowerCase();
      if (REDIRECT_PARAMS.has(key) && (
        val.startsWith('http://') ||
        val.startsWith('https://') ||
        val.startsWith('//') ||
        val.startsWith('javascript:') ||
        val.startsWith('data:')
      )) {
        redirectHit = `${k}=${maskUrlSecrets(v).masked.slice(0, 50)}`;
        break;
      }
    }
    if (redirectHit) {
      addRule(
        'redirect_param',
        'Open redirect parameter',
        15,
        'Contains a URL parameter that may silently bounce you to a different external site.',
        redirectHit
      );
    }

    // Phishing keywords (10 pts each, capped at 20 pts)
    const inspectText = (hostname + ' ' + parsed.pathname + ' ' + parsed.search).toLowerCase();
    const matchedWords = [];
    for (const kw of PHISHING_KEYWORDS) {
      // Match cleanly on separators, or inside host labels (for e.g. paypalsecure.com)
      const boundaryRe = new RegExp(`(?:^|[^a-z])${kw}(?:[^a-z]|$)`, 'i');
      if (boundaryRe.test(inspectText)) {
        matchedWords.push(kw);
      } else if (hostname.includes(kw) && kw.length >= 5) {
        matchedWords.push(kw);
      }
      if (matchedWords.length >= 2) break;
    }
    if (matchedWords.length > 0) {
      const pts = Math.min(MAX_PHISHING_POINTS, matchedWords.length * 10);
      addRule(
        'phishing_words',
        'Phishing-related words',
        pts,
        `Contains urgency or account-related keyword(s) often seen in credential phishing: ${matchedWords.join(', ')}.`,
        matchedWords.join(', ')
      );
    }

    // Many hyphens in hostname (ignore mandatory xn-- punycode prefix and its code separator)
    const hyphenInspectHost = hostname
      .split('.')
      .map(lbl => lbl.startsWith('xn--') ? lbl.replace(/^xn--[^-]*-?/, '') : lbl)
      .join('.');
    const hyphenCount = (hyphenInspectHost.match(/-/g) || []).length;
    if (hyphenCount >= 3) {
      addRule(
        'many_hyphens',
        'Many hyphens in domain',
        10,
        `Domain contains ${hyphenCount} hyphens, a common pattern in spoofed brand domains.`,
        hostname
      );
    }

    // Long URL
    if (!opts.isEmbedded && trimmed.length > 100) {
      addRule(
        'long_url',
        'Unusually long address',
        10,
        `URL is ${trimmed.length} characters long, which can hide suspicious parameters or the real destination.`,
        `${trimmed.length} chars`
      );
    }

    return {
      type: 'Web Link',
      scheme: implicitScheme ? '(none)' : parsed.protocol,
      host: rawHostNoPort || hostname,
      realHost: rawHostDisplay,
      port: parsed.port || (parsed.protocol === 'https:' ? '443 (default)' : parsed.protocol === 'http:' ? '80 (default)' : ''),
      path: parsed.pathname || '/',
      query: parsed.search ? maskUrlSecrets(parsed.search).masked : '',
      // OAuth callbacks put access_token in the fragment — mask it the
      // same way as the query so it cannot leak via the breakdown.
      fragment: parsed.hash ? maskUrlSecrets(parsed.hash).masked : '',
      hasCredentials,
      hasAtTrick,
      rules
    };
  }

  function analyze(rawInput) {
    const raw = stripControlChars(rawInput).trim();
    if (!raw) {
      return {
        empty: true,
        contentType: 'Empty',
        score: 0,
        level: 'Low risk',
        levelKey: 'low',
        rules: [],
        maskedContent: '',
        defangedContent: '',
        secretsMasked: 0,
        breakdown: {},
        embeddedLinks: [],
        advice: 'Upload a QR image, start your camera, or paste text/a URL to inspect it safely.'
      };
    }

    let contentType = 'Plain Text';
    let rules = [];
    let breakdown = {};
    let maskedContent = raw;
    let secretsMasked = 0;
    let embeddedLinks = [];
    let defangedContent = defangUrl(raw);

    const addRule = (id, title, points, reason, evidence) => {
      rules.push({ id, title, points, reason, evidence: evidence || '' });
    };

    // 1. Check Wi-Fi QR
    if (/^WIFI:/i.test(raw)) {
      contentType = 'Wi-Fi';
      const wifi = parseWifiFields(raw);
      const maskRes = maskWifiPassword(raw);
      maskedContent = maskRes.masked;
      secretsMasked = maskRes.maskedCount;
      defangedContent = maskedContent;

      breakdown = {
        'Network Name (SSID)': wifi.ssid || '(not specified)',
        'Encryption Type': wifi.type || 'OPEN (none)',
        'Password': wifi.hasPassword ? `Hidden (${wifi.passwordLength} chars)` : 'None',
        'Hidden Network': wifi.hidden ? 'Yes' : 'No'
      };

      if (!wifi.type || wifi.type === 'NOPASS' || wifi.type === 'NONE') {
        addRule(
          'open_wifi',
          'Open Wi-Fi network',
          40,
          'Connects to an unencrypted Wi-Fi network. Attackers can monitor traffic or launch man-in-the-middle attacks on open hotspots.',
          wifi.ssid || 'nopass'
        );
      } else if (wifi.type === 'WEP') {
        addRule(
          'wep_wifi',
          'Weak WEP Wi-Fi',
          30,
          'WEP encryption is broken and can be cracked in minutes. Avoid joining WEP networks for sensitive tasks.',
          `T:${wifi.type}`
        );
      } else {
        addRule(
          'secured_wifi',
          'Secured Wi-Fi auto-join',
          10,
          'Joining an unknown Wi-Fi via QR code can still connect you to a rogue hotspot ("Evil Twin"). Confirm the network name with staff.',
          `T:${wifi.type}`
        );
      }
    }
    // 2. Check EMVCo Payment QR (starts with 000201)
    else if (/^000201/.test(raw) && raw.length >= 20) {
      contentType = 'EMV Payment QR';
      const emv = parseEmvQr(raw);
      breakdown = {
        'Standard': 'EMVCo Merchant-Presented QR',
        'Format Version': emv.formatIndicator || '01',
        'Type': emv.initiationMethod,
        'Merchant Name': emv.merchantName || '(not provided)',
        'Merchant City': emv.merchantCity || '(not provided)',
        'Country': emv.country || '(not provided)',
        'Currency': emv.currency || '(not specified)',
        'Amount': emv.amount ? `${emv.currency ? emv.currency + ' ' : ''}${emv.amount}` : 'Prompted by app',
        'CRC-16 Checksum': emv.crcValid === true ? `Valid (${emv.crcTag})` : emv.crcValid === false ? `INVALID (${emv.crcTag})` : 'Missing'
      };
      addRule(
        'emv_payment',
        'EMV payment QR code',
        30,
        'Initiates a financial payment via EMVCo QR (e.g., Raast, UPI, card QR). Always verify the merchant name and amount before paying.',
        emv.merchantName || '000201'
      );
      if (emv.crcValid === false) {
        addRule(
          'malformed_url',
          'Invalid EMV checksum',
          40,
          'The QR CRC-16 checksum does not match its contents — the code may be tampered with or corrupted.',
          emv.crcTag
        );
      }
    }
    // 3. Check SMS / MMS
    else if (/^(?:sms|smsto|mms|mmsto):/i.test(raw)) {
      contentType = 'SMS';
      const body = raw.replace(/^(?:sms|smsto|mms|mmsto):/i, '');
      const parts = body.split(/[?:]/);
      // A pre-filled message can carry a link with a token/password —
      // mask before display, history storage, and export, like URLs.
      const smsMask = maskTextSecrets(raw);
      maskedContent = smsMask.masked;
      secretsMasked = smsMask.maskedCount;
      defangedContent = defangUrl(maskedContent);
      breakdown = {
        'Protocol': raw.split(':')[0].toUpperCase(),
        'Recipient': parts[0] || '(blank)',
        'Message Preview': maskTextSecrets(parts.slice(1).join(':').replace(/^body=/i, '')).masked || '(empty)'
      };
      addRule(
        'sms_uri',
        'SMS / message action',
        30,
        'Automatically opens your SMS app with a pre-filled recipient or message. Used in toll-fraud and smishing attacks.',
        parts[0] || 'sms:'
      );
      embeddedLinks = extractEmbeddedUrls(body);
    }
    // 4. Check Phone Call
    else if (/^(?:tel|callto|facetime):/i.test(raw)) {
      contentType = 'Phone';
      const number = raw.replace(/^(?:tel|callto|facetime):/i, '');
      breakdown = {
        'Protocol': raw.split(':')[0].toLowerCase() + ':',
        'Phone Number': number || '(blank)'
      };
      addRule(
        'phone_call',
        'Phone call action',
        20,
        'Immediately prompts a phone call. Verify the number first to avoid vishing (voice phishing) or premium-rate numbers.',
        number
      );
    }
    // 5. Check Email URI or plain email address
    else if (/^mailto:/i.test(raw) || isEmailAddress(raw)) {
      contentType = 'Email';
      const isUri = /^mailto:/i.test(raw);
      const addr = isUri ? raw.replace(/^mailto:/i, '').split('?')[0] : raw;
      const subjectMatch = isUri ? raw.match(/[?&]subject=([^&]+)/i) : null;
      // A mailto body/subject can carry a link with a token/password —
      // mask before display, history storage, and export, like URLs.
      const mailMask = maskTextSecrets(raw);
      maskedContent = mailMask.masked;
      secretsMasked = mailMask.maskedCount;
      defangedContent = defangUrl(maskedContent);
      breakdown = {
        'Email Address': addr || '(blank)',
        'Format': isUri ? 'mailto: URI' : 'Plain email address'
      };
      if (subjectMatch) {
        let subject;
        try { subject = decodeURIComponent(subjectMatch[1]); } catch (_) { subject = subjectMatch[1]; }
        breakdown['Subject'] = maskTextSecrets(subject).masked;
      }
      addRule(
        'email_uri',
        'Email action',
        10,
        'Prepares an email to an external recipient. Confirm the address before sending personal or financial information.',
        addr
      );
      if (isUri) embeddedLinks = extractEmbeddedUrls(raw);
    }
    // 6. Check vCard / MECARD / Calendar event
    else if (/^BEGIN:VCARD/i.test(raw) || /^MECARD:/i.test(raw) || /^BEGIN:VEVENT/i.test(raw)) {
      contentType = /^BEGIN:VEVENT/i.test(raw) ? 'Calendar Event' : 'Contact Card';
      const nameMatch = raw.match(/(?:^|\n)FN(?:;[^:]*)?:([^\r\n]+)/i) || raw.match(/MECARD:.*?\bN:([^;]+)/i);
      const orgMatch = raw.match(/(?:^|\n)ORG(?:;[^:]*)?:([^\r\n]+)/i);
      const telMatch = raw.match(/(?:^|\n)TEL(?:;[^:]*)?:([^\r\n]+)/i) || raw.match(/\bTEL:([^;]+)/i);
      const emailMatch = raw.match(/(?:^|\n)EMAIL(?:;[^:]*)?:([^\r\n]+)/i) || raw.match(/\bEMAIL:([^;]+)/i);
      const summaryMatch = raw.match(/(?:^|\n)SUMMARY:([^\r\n]+)/i);
      if (nameMatch) breakdown['Name'] = nameMatch[1].trim();
      if (summaryMatch) breakdown['Event'] = summaryMatch[1].trim();
      if (orgMatch) breakdown['Organization'] = orgMatch[1].trim();
      if (telMatch) breakdown['Phone'] = telMatch[1].trim();
      if (emailMatch) breakdown['Email'] = emailMatch[1].trim();
      const maskRes = maskTextSecrets(raw);
      maskedContent = maskRes.masked;
      secretsMasked = maskRes.maskedCount;
      embeddedLinks = extractEmbeddedUrls(raw);
      breakdown['Embedded Links'] = embeddedLinks.length ? `${embeddedLinks.length} found` : 'None';
    }
    // 7. Check URL / URI / Bare URL
    else if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(raw) && !/^[a-zA-Z]:\\/.test(raw) && (
      /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//i.test(raw) ||
      DANGEROUS_SCHEMES.has(raw.split(':')[0].toLowerCase()) ||
      PAYMENT_SCHEMES.has(raw.split(':')[0].toLowerCase()) ||
      APP_LINK_SCHEMES.has(raw.split(':')[0].toLowerCase()) ||
      /^h[tx]{1,4}ps?:/i.test(raw)
    ) || looksLikeBareUrl(raw) || looksLikeMalformedUrl(raw)) {
      const urlRes = analyzeUrl(raw);
      contentType = urlRes.type;
      rules = urlRes.rules;

      const maskRes = maskUrlSecrets(raw);
      maskedContent = maskRes.masked;
      secretsMasked = maskRes.maskedCount;
      defangedContent = defangUrl(maskedContent);

      breakdown = {
        'Protocol': urlRes.scheme || '(none)',
        'Real Host': urlRes.realHost || '(none)',
        'Port': urlRes.port || '(default)',
        'Path': urlRes.path || '/',
      };
      if (urlRes.query) breakdown['Query'] = urlRes.query;
      if (urlRes.fragment) breakdown['Fragment'] = urlRes.fragment;
      if (urlRes.hasCredentials) breakdown['Embedded Credentials'] = 'Masked for safety';
      if (urlRes.hasAtTrick) breakdown['Warning'] = '"@" authority trick detected — real host differs from prefix';
    }
    // 8. Plain text (still scan for hidden embedded links!)
    else {
      contentType = 'Plain Text';
      const maskRes = maskTextSecrets(raw);
      maskedContent = maskRes.masked;
      secretsMasked = maskRes.maskedCount;
      embeddedLinks = extractEmbeddedUrls(raw);
      breakdown = {
        'Character Length': `${raw.length} characters`,
        'Embedded Links': embeddedLinks.length ? `${embeddedLinks.length} found` : 'None'
      };
    }

    // Evaluate any embedded links found inside vCards, SMS, email, or plain text
    const embeddedResults = [];
    const seenRuleKeys = new Set(rules.map(r => r.id));
    for (const link of embeddedLinks) {
      const sub = analyzeUrl(link, { isEmbedded: true });
      const subMasked = maskUrlSecrets(link).masked;
      let subScore = 0;
      for (const r of sub.rules) {
        subScore += r.points;
        const key = `${r.id}:${r.evidence}`;
        if (!seenRuleKeys.has(r.id) || r.id === 'short_link' || r.id === 'brand_imitation') {
          if (!seenRuleKeys.has(key)) {
            addRule(
              r.id,
              `${r.title} (embedded link)`,
              r.points,
              `Hidden inside ${contentType.toLowerCase()}: ${r.reason}`,
              r.evidence || subMasked
            );
            seenRuleKeys.add(r.id);
            seenRuleKeys.add(key);
          }
        }
      }
      embeddedResults.push({
        url: subMasked,
        defanged: defangUrl(subMasked),
        realHost: sub.realHost,
        score: Math.min(MAX_SCORE, subScore)
      });
    }

    // Sort rules highest risk first
    rules.sort((a, b) => b.points - a.points);

    const rawScore = rules.reduce((sum, r) => sum + r.points, 0);
    const score = Math.min(MAX_SCORE, rawScore);

    let level = 'Low risk';
    let levelKey = 'low';
    let advice = 'No obvious red flags were detected by our offline rules. Still confirm the QR source looks authentic and has no pasted stickers over it before trusting it.';

    if (score >= 50) {
      level = 'High risk';
      levelKey = 'high';
      advice = 'DO NOT open or act on this QR code. It triggered high-severity warning signs commonly seen in phishing, malware downloads, or hijacked payments. Verify directly through an official app or website.';
    } else if (score >= 20) {
      level = 'Suspicious';
      levelKey = 'medium';
      advice = 'Proceed with caution. Verify the real destination, sender, or network name with a trusted person before opening this link, joining this Wi-Fi, or sending a payment/SMS.';
    }

    return {
      empty: false,
      contentType,
      score,
      rawScore,
      level,
      levelKey,
      rules,
      maskedContent,
      defangedContent,
      secretsMasked,
      breakdown,
      embeddedLinks: embeddedResults,
      advice,
      timestamp: new Date().toISOString()
    };
  }

  // CWE-1236 CSV formula injection prevention
  function sanitizeCsvCell(value) {
    let s = String(value == null ? '' : value);
    if (/^[=+\-@\t\r]/.test(s)) {
      s = "'" + s;
    }
    return '"' + s.replace(/"/g, '""') + '"';
  }

  // Core specification + extended test suite
  const TEST_CASES = [
    // Original 10 tests
    { label: 'Trusted Google HTTPS link', input: 'https://www.google.com', expectedScore: 0, expectedLevel: 'Low risk', group: 'Core' },
    { label: 'HTTP IP login page', input: 'http://192.168.1.5/login', expectedScore: 65, expectedLevel: 'High risk', group: 'Core' },
    { label: 'Impersonated PayPal on .xyz', input: 'https://paypa1-secure.xyz/verify', expectedScore: 85, expectedLevel: 'High risk', group: 'Core' },
    { label: '@ authority spoofing trick', input: 'https://google.com@evil.com', expectedScore: 50, expectedLevel: 'High risk', group: 'Core' },
    { label: 'Shortened bit.ly link', input: 'https://bit.ly/abc', expectedScore: 25, expectedLevel: 'Suspicious', group: 'Core' },
    { label: 'JavaScript execution URI', input: 'javascript:alert(1)', expectedScore: 80, expectedLevel: 'High risk', group: 'Core' },
    { label: 'Open Wi-Fi hotspot', input: 'WIFI:T:nopass;S:Cafe;;', expectedScore: 40, expectedLevel: 'Suspicious', group: 'Core' },
    { label: 'Direct APK download', input: 'https://example.com/app.apk', expectedScore: 50, expectedLevel: 'High risk', group: 'Core' },
    { label: 'Direct phone call URI', input: 'tel:+923001234567', expectedScore: 20, expectedLevel: 'Suspicious', group: 'Core' },
    { label: 'Harmless plain text', input: 'Hello class', expectedScore: 0, expectedLevel: 'Low risk', group: 'Core' },
    // Upgraded 5 tests
    { label: 'Bare IP with /login', input: '192.168.1.5/login', expectedScore: 45, expectedLevel: 'Suspicious', group: 'Upgrade' },
    { label: 'Bare @ trick URL', input: 'google.com@evil.com', expectedScore: 50, expectedLevel: 'High risk', group: 'Upgrade' },
    { label: 'Bare brand + phishing domain', input: 'paypalsecure.com', expectedScore: 60, expectedLevel: 'High risk', group: 'Upgrade' },
    { label: 'Benign word collision (pineapple)', input: 'pineapple.com', expectedScore: 0, expectedLevel: 'Low risk', group: 'Upgrade' },
    { label: 'vCard containing HTTP bit.ly link', input: 'BEGIN:VCARD\nVERSION:3.0\nFN:Ali\nURL:http://bit.ly/abc\nEND:VCARD', expectedScore: 45, expectedLevel: 'Suspicious', group: 'Upgrade' },
    // Bonus security edge-case tests
    { label: 'WEP Wi-Fi with password masked', input: 'WIFI:T:WEP;S:LabWifi;P:SuperSecret123;;', expectedScore: 30, expectedLevel: 'Suspicious', group: 'Bonus', expectMasked: true },
    { label: 'Punycode look-alike domain', input: 'https://xn--pple-43d.com', expectedScore: 30, expectedLevel: 'Suspicious', group: 'Bonus' },
    { label: 'SMS URI action', input: 'SMSTO:+923001234567:Send OTP', expectedScore: 30, expectedLevel: 'Suspicious', group: 'Bonus' },
    { label: 'EMVCo payment QR (Pakistan sample)', input: '0002010102115204000053035865405100.05802PK5911Coffee Shop6006Lahore6304ABCD', expectedScore: 70, expectedLevel: 'High risk', group: 'Bonus' },
    { label: 'Plain email address', input: 'student@university.edu.pk', expectedScore: 10, expectedLevel: 'Low risk', group: 'Bonus' },
    { label: 'App deep link (intent)', input: 'intent://scan/#Intent;scheme=zxing;end', expectedScore: 30, expectedLevel: 'Suspicious', group: 'Bonus' },
    { label: 'XSS script injection payload', input: '<script>alert("xss")</script>', expectedScore: 0, expectedLevel: 'Low risk', group: 'Bonus' }
  ];

  function runSelfTests() {
    return TEST_CASES.map(tc => {
      const result = analyze(tc.input);
      const scoreOk = result.score === tc.expectedScore;
      const levelOk = result.level === tc.expectedLevel;
      const maskOk = tc.expectMasked ? (result.secretsMasked > 0 && !result.maskedContent.includes('SuperSecret123')) : true;
      return {
        label: tc.label,
        group: tc.group,
        input: tc.input,
        expectedScore: tc.expectedScore,
        actualScore: result.score,
        expectedLevel: tc.expectedLevel,
        actualLevel: result.level,
        passed: scoreOk && levelOk && maskOk,
        contentType: result.contentType,
        rulesTriggered: result.rules.map(r => `${r.title} (+${r.points})`).join(', ') || 'None'
      };
    });
  }

  return {
    analyze,
    defangUrl,
    maskTextSecrets,
    sanitizeCsvCell,
    computeCrc16Ccitt,
    runSelfTests,
    TEST_CASES,
    MAX_SCORE
  };
});
