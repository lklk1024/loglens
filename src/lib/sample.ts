// Sample data for the "Load sample" button.
// Documentation IP ranges only (RFC 5737). Not real traffic.
const access = (ip: string, time: string, req: string, status: number, bytes: number, ua: string) =>
  `${ip} - - [${time} +0900] "${req} HTTP/1.1" ${status} ${bytes} "-" "${ua}"`;

const BROWSER = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 Safari/605.1.15";
const PHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148";

const lines: string[] = [
  access("192.0.2.10", "01/Dec/2026:09:00:01", "GET /", 200, 5123, BROWSER),
  access("192.0.2.10", "01/Dec/2026:09:00:02", "GET /assets/app.css", 200, 812, BROWSER),
  access("192.0.2.11", "01/Dec/2026:09:01:15", "GET /products?category=shoes", 200, 9033, PHONE),
  access("192.0.2.11", "01/Dec/2026:09:01:40", "GET /products/1042", 200, 4410, PHONE),
  access("192.0.2.12", "01/Dec/2026:09:02:03", "POST /cart", 302, 0, BROWSER),
  access("192.0.2.12", "01/Dec/2026:09:02:04", "GET /cart", 200, 3301, BROWSER),
  access("198.51.100.23", "01/Dec/2026:09:05:10", "GET /products?id=1%27%20OR%201%3D1--", 500, 120, BROWSER),
  access("198.51.100.23", "01/Dec/2026:09:05:12", "GET /products?id=1%20UNION%20SELECT%20username,password%20FROM%20users", 500, 120, BROWSER),
  access("198.51.100.23", "01/Dec/2026:09:05:15", "GET /search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", 200, 2210, BROWSER),
  access("192.0.2.13", "01/Dec/2026:09:06:00", "GET /blog/selecting-a-union-rep", 200, 7012, BROWSER),
  access("203.0.113.66", "01/Dec/2026:09:10:00", "GET /download?file=..%2F..%2F..%2Fetc%2Fpasswd", 400, 0, "curl/8.7.1"),
  access("192.0.2.14", "01/Dec/2026:09:12:30", "GET /login", 200, 2048, PHONE),
  access("192.0.2.14", "01/Dec/2026:09:12:45", "POST /login", 302, 0, PHONE),
];

// A scanner walking common paths: produces a 4xx burst
const probes = [
  "/.env", "/.git/config", "/wp-login.php", "/phpmyadmin/", "/admin", "/backup.zip", "/config.php",
  "/.aws/credentials", "/server-status", "/old/", "/test.php", "/api/v1/debug", "/.DS_Store",
  "/xmlrpc.php", "/vendor/phpunit/", "/console", "/actuator/env", "/db.sql", "/.htaccess", "/web.config",
  "/info.php", "/shell.php",
];
probes.forEach((p, i) => {
  const ss = String(i % 60).padStart(2, "0");
  lines.push(access("203.0.113.66", `01/Dec/2026:09:20:${ss}`, `GET ${p}`, 404, 162, "Mozilla/5.00 (Nikto/2.5.0)"));
});

lines.push(
  access("192.0.2.10", "01/Dec/2026:09:30:00", "GET /products/2001", 200, 4520, BROWSER),
  access("192.0.2.15", "01/Dec/2026:09:31:10", "GET /api/stock?id=2001", 503, 89, BROWSER),
  JSON.stringify({
    timeStamp: "2026-12-01T00:40:02Z",
    category: "ApplicationGatewayFirewallLog",
    properties: {
      clientIp: "198.51.100.77",
      requestUri: "/products?id=1;sleep(5)",
      ruleId: "942100",
      message: "SQL Injection Attack Detected via libinjection",
      action: "Blocked",
      hostname: "shop.example.com",
    },
  }),
  JSON.stringify({
    time: "2026-12-01T00:41:30Z",
    category: "FrontDoorWebApplicationFirewallLog",
    properties: {
      clientIP: "198.51.100.77",
      requestUri: "https://shop.example.com:443/p?u=javascript:alert(document.cookie)",
      ruleName: "Microsoft_DefaultRuleSet-2.1-XSS-941100",
      action: "Block",
    },
  }),
  JSON.stringify({
    timeStamp: "2026-12-01T00:42:00Z",
    category: "ApplicationGatewayFirewallLog",
    properties: { clientIp: "192.0.2.16", requestUri: "/search?q=rock%26roll", ruleId: "920230", message: "Multiple URL Encoding Detected", action: "Matched" },
  }),
);

export const SAMPLE_LOG = lines.join("\n");
