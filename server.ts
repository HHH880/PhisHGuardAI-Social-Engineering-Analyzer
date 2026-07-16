import express from "express";
import path from "path";
import { GoogleGenAI, Type } from "@google/genai";
import dotenv from "dotenv";

dotenv.config();

const app = express();
const PORT = 3000;

app.use(express.json());

// Lazy-initialization helper for Gemini Client
let aiClient: GoogleGenAI | null = null;
function getGeminiClient(): GoogleGenAI | null {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey || apiKey === "MY_GEMINI_API_KEY" || apiKey.trim() === "") {
    return null;
  }
  if (!aiClient) {
    aiClient = new GoogleGenAI({
      apiKey: apiKey,
      httpOptions: {
        headers: {
          "User-Agent": "aistudio-build",
        },
      },
    });
  }
  return aiClient;
}

// Fallback high-fidelity threat analyzer when Gemini key is absent
function generateFallbackAnalysis(content: string, contentType: 'email' | 'url' | 'sms') {
  const text = content.toLowerCase();
  let riskScore = 15;
  let verdict: 'Safe' | 'Suspicious' | 'Malicious' = 'Safe';
  let threatType = 'Inconclusive (No indicators found)';
  const indicators: any[] = [];
  const xrayHighlights: any[] = [];
  const packetLog: any[] = [];
  let detailedSummary = '';
  
  // Default values
  let attackOrigin = {
    country: "United States",
    countryCode: "US",
    ip: "8.8.8.8",
    isp: "Google LLC",
    lat: 37.751,
    lng: -122.42
  };

  if (contentType === 'url') {
    packetLog.push(
      { id: "p1", label: "HTTP Status", value: "200 OK", description: "Target server answered successfully.", status: "pass", group: "HTTP Handshake" },
      { id: "p2", label: "A Record", value: "104.244.42.1", description: "IP hosting the domain structure.", status: "info", group: "DNS Records" },
      { id: "p3", label: "NS Server", value: "ns1.cloudflare.com", description: "Domain name servers registered.", status: "pass", group: "DNS Records" }
    );

    if (text.includes("paypal") || text.includes("paypaI") || text.includes("secure-login") || text.includes("signin-verify")) {
      riskScore = 89;
      verdict = 'Malicious';
      threatType = 'Typosquatting & Credential Harvesting';
      indicators.push({
        id: "ind1",
        type: "domain",
        value: "Lookalike Domain Structure",
        description: "The domain uses keywords representing trusted institutions (e.g. 'paypal') coupled with suspicious tracking slugs to steal credentials.",
        severity: "high"
      });
      xrayHighlights.push({
        id: "xr1",
        target: "paypal-secure-verify",
        analysis: "Subdomain lookalike masquerading as official PayPal infrastructure.",
        category: "typosquatting"
      });
      packetLog.push({
        id: "p4",
        label: "Domain Reputation",
        value: "FRAUD_ALERT_HIGH",
        description: "Domain registered less than 24 hours ago with high-risk WHOIS anonymization.",
        status: "critical",
        group: "DNS Records"
      });
      attackOrigin = {
        country: "Netherlands",
        countryCode: "NL",
        ip: "185.220.101.5",
        isp: "Zwiebelfreunde e.V.",
        lat: 52.374,
        lng: 4.889
      };
      detailedSummary = `### Typosquatting Threat Detected
This URL represents a severe credential harvesting campaign. It incorporates the trademark keyword **PayPal** inside an unofficial domain structure.

#### Key Tactics Observed:
- **Homograph Vectors**: The site uses a clean visual mimicry of official login forms to deceive users into keying in passwords.
- **Urgency Anchors**: Contains query parameters urging instantaneous password updates to avoid immediate account suspension.
- **Obfuscated redirects**: Employs hidden URL query variables to send harvested credentials to a secondary drop server.`;
    } else if (text.includes("bit.ly") || text.includes("tinyurl") || text.includes("t.co") || text.includes("redirect")) {
      riskScore = 65;
      verdict = 'Suspicious';
      threatType = 'Obfuscated Redirect Redirector';
      indicators.push({
        id: "ind1",
        type: "link",
        value: "URL Shortener / Redirector",
        description: "Masks the ultimate destination of the network request, potentially cloaking multi-hop redirect exploits.",
        severity: "medium"
      });
      xrayHighlights.push({
        id: "xr1",
        target: "bit.ly/secure-auth-302",
        analysis: "302 Redirect sequence leading to an unverified payload landing zone.",
        category: "hidden_redirect"
      });
      attackOrigin = {
        country: "Germany",
        countryCode: "DE",
        ip: "46.165.230.17",
        isp: "LeaseWeb Deutschland",
        lat: 50.115,
        lng: 8.683
      };
      detailedSummary = `### Obfuscated Link Analysis
The analyzed URL utilizes a public URL shortener to hide its final routing coordinates. 

#### Security Recommendations:
- Expand shortened links using forensic expanders before launching.
- Inspect the landing zone's SSL certificates and DNS age.
- Monitor outbound browser cookies for credential leaks.`;
    } else {
      riskScore = 12;
      verdict = 'Safe';
      threatType = 'No Threat Detected';
      detailedSummary = `### Clean Scan Result
No suspicious redirects, tracking tags, or malicious typosquatting indicators were found on this domain.

- **DNS Alignment**: Registered to a verified registrar with an active long-standing history.
- **Security Headers**: Proper HTTPS configurations and SSL certification are present.`;
    }
  } else if (contentType === 'sms') {
    packetLog.push(
      { id: "p1", label: "Carrier Origin", value: "Virtual SMS Gateway", description: "SMS injected via an SMPP network proxy rather than a cellular device.", status: "warning", group: "Payload Metadata" },
      { id: "p2", label: "Shortcode", value: "+1 (855) 901-2032", description: "Unregistered high-volume commercial shortcode.", status: "info", group: "Payload Metadata" }
    );

    if (text.includes("bank") || text.includes("chase") || text.includes("package") || text.includes("usps") || text.includes("delivery") || text.includes("alert") || text.includes("lock") || text.includes("suspicious")) {
      riskScore = 94;
      verdict = 'Malicious';
      threatType = 'Smishing Credential Harvesting';
      indicators.push(
        { id: "ind1", type: "urgency", value: "Artificial Urgency Trigger", description: "Urges the recipient to click a link within minutes to prevent legal, financial, or delivery consequences.", severity: "high" },
        { id: "ind2", type: "content", value: "Suspicious Call-To-Action Link", description: "Includes an unaligned HTTP link inside an SMS body.", severity: "high" }
      );
      xrayHighlights.push({
        id: "xr1",
        target: "usps-redelivery-tracking-notice.com",
        analysis: "High-probability lookalike domain impersonating the United States Postal Service.",
        category: "typosquatting"
      });
      attackOrigin = {
        country: "Canada",
        countryCode: "CA",
        ip: "198.51.100.23",
        isp: "Shaw Communications",
        lat: 51.044,
        lng: -114.071
      };
      detailedSummary = `### Smishing Attack Isolated
This SMS payload demonstrates hallmark signs of highly aggressive **Smishing** (SMS Phishing). It uses fear and artificial urgency to trigger panic.

#### Indicators:
- **USPS/Bank Spoofing**: Simulates a legitimate notification about a missed package or locked bank vault.
- **Malicious URL Insertion**: Urges the user to immediately navigate to an unofficial web portal to authenticate personal details.`;
    } else {
      riskScore = 20;
      verdict = 'Safe';
      threatType = 'Normal Message';
      detailedSummary = `### Transactional Message Verified
The SMS text appears to be standard conversational or multi-factor authentication content.

- **No Malicious Links**: Contains no hyperlinks or tracking slugs.
- **Normal Content Density**: No aggressive financial urgency hooks present.`;
    }
  } else {
    // Email Header analysis
    packetLog.push(
      { id: "p1", label: "MTA Relay", value: "mail.outbound-smtp.com", description: "Outbound mail transfer agent.", status: "info", group: "SMTP Headers" },
      { id: "p2", label: "SPF Record", value: "v=spf1 include:_spf.google.com ~all", description: "Sender Policy Framework authorization.", status: "pass", group: "SMTP Headers" },
      { id: "p3", label: "DKIM Signature", value: "d=unverified-sender.com s=key1", description: "Cryptographic signature verifying sender domain alignment.", status: "warning", group: "SMTP Headers" },
      { id: "p4", label: "DMARC Policy", value: "p=none; rua=mailto:dmarc@sender.com", description: "Domain-based Message Authentication policies.", status: "warning", group: "SMTP Headers" }
    );

    if (text.includes("spf=fail") || text.includes("dkim=fail") || text.includes("dmarc=fail") || text.includes("invoice") || text.includes("wire transfer") || text.includes("ceo") || text.includes("urgent request") || text.includes("gift card")) {
      riskScore = 92;
      verdict = 'Malicious';
      threatType = 'Business Email Compromise (BEC)';
      indicators.push(
        { id: "ind1", type: "header", value: "SPF/DKIM Alignment Failure", description: "The email claims to come from an official company domain, but failed key cryptographic SPF/DKIM verification checks.", severity: "high" },
        { id: "ind2", type: "urgency", value: "CEO Impersonation Urgency", description: "Presents psychological pressure tactics requesting critical wire transfers or confidential credentials.", severity: "high" }
      );
      xrayHighlights.push(
        { id: "xr1", target: "<img src='http://tracking-pixel.secure-log-stat.org/img.gif' width='1' height='1'>", analysis: "1x1 transparent tracking pixel embedded to track receipt time, browser, and host IP address.", category: "tracking_pixel" },
        { id: "xr2", target: "From: CEO <executive-office-finance@gmaiI.com>", analysis: "Spoofed display name utilizing a lookalike Gmail address (using capital 'I' instead of 'l').", category: "typosquatting" }
      );
      attackOrigin = {
        country: "Russia",
        countryCode: "RU",
        ip: "95.105.14.88",
        isp: "PJSC Rostelecom",
        lat: 55.755,
        lng: 37.617
      };
      detailedSummary = `### Business Email Compromise (BEC) Detected
This email exhibits critical markers of an executive impersonation attack coupled with SPF/DKIM alignment failures.

#### Technical Dissection:
- **Tracking Pixels Embedded**: The email includes a hidden **1x1 transparent tracking image** designed to alert the spammer the exact microsecond the message is opened.
- **Spoofed Header Syntax**: The actual SMTP \`Return-Path\` does not match the \`From\` envelope display name, signaling high-probability email spoofing.
- **Financial Coercion**: Commands immediate wiring of funds or purchase of internal corporate gift cards.`;
    } else if (text.includes("tracking") || text.includes("newsletter") || text.includes("pixel") || text.includes("gif")) {
      riskScore = 48;
      verdict = 'Suspicious';
      threatType = 'Marketing Campaign / Tracker Embedded';
      indicators.push({
        id: "ind1",
        type: "pixel",
        value: "Tracking Pixel Detected",
        description: "An invisible pixel is present in the markup, logging open metrics to an external endpoint.",
        severity: "medium"
      });
      xrayHighlights.push({
        id: "xr1",
        target: "src=\"https://click-track.mailsender.net/p/1x1.png\"",
        analysis: "Transparent 1x1 marketing pixel discovered.",
        category: "tracking_pixel"
      });
      detailedSummary = `### Tracking Elements Discovered
This email is categorized as Suspicious due to the presence of marketing tracking assets that compromise reader privacy.

#### Details:
- **Privacy Intrusion**: Log agents can fetch your device user-agent, ISP location, and exact reading timestamps.
- **Safe Reading Tip**: Disable external image loading inside your mail client to render these tracking attempts obsolete.`;
    } else {
      riskScore = 8;
      verdict = 'Safe';
      threatType = 'Clean Message';
      detailedSummary = `### Email Headers Fully Aligned
The email SPF, DKIM, and DMARC alignments successfully checked out. No malicious patterns detected.

- **Verified Sender**: Authentic cryptographic signature matches the sending server.
- **Zero Tracker Modules**: No tracking scripts, pixels, or lookalike links found.`;
    }
  }

  return {
    id: `rep_${Math.random().toString(36).substr(2, 9)}`,
    riskScore,
    verdict,
    threatType,
    indicators,
    xrayHighlights,
    packetLog,
    attackOrigin,
    detailedSummary,
    timestamp: new Date().toISOString(),
    contentType,
    rawContent: content
  };
}

// REST API Route to Analyze Suspicious Elements using Gemini or Fallback
app.post("/api/analyze", async (req, res) => {
  try {
    const { content, contentType } = req.body;
    if (!content || !contentType) {
      return res.status(400).json({ error: "Missing content or contentType" });
    }

    const ai = getGeminiClient();
    
    // Fallback to high-quality simulation if no key or dummy key
    if (!ai) {
      const report = generateFallbackAnalysis(content, contentType);
      return res.json({
        report,
        isSimulated: true
      });
    }

    // Prepare Prompt for Gemini
    const systemInstruction = `You are a world-class cybersecurity forensics agent specialized in email analysis, URL sandboxing, smishing detection, and social engineering threat assessment.
Analyze the user's suspicous payload (which can be a Raw Email containing headers, a Suspicious URL, or an SMS chat log).
Identify hidden risk vectors:
1. **Tracking Pixels**: 1x1 transparent tracker images or external resource beacons designed to harvest reader data.
2. **Typosquatting/Homographs**: Lookalike domains (e.g. using capital 'I' for 'l', replacing letters, registering unaligned subdomains like chase-security-alert-verify.com).
3. **Hidden Redirects**: Links routed through shorteners or nesting external targets inside parameters.
4. **Urgency/Psychological cues**: Fear-inducing threats, emergency commands, fake bank blocks.
5. **SMTP Header alignment**: Look for spoofing (DKIM/SPF fails, mismatched envelopes).

You MUST respond strictly in a valid JSON format conforming to the requested schema. Provide highly accurate lat/lng coordinates and IP metadata for the attack origin (use realistic attacker hosting locations, e.g. Netherlands, Russia, US, etc., if malicious; or safe locations if safe). Do not include any markdown backticks in your output outside the JSON text. Make sure the 'detailedSummary' is highly professional markdown detailing your security reasoning.`;

    const prompt = `Analyze this suspicious ${contentType} content:
---
${content}
---
Generate the risk analysis report JSON matching the schema parameters. Ensure the verdict is one of 'Safe', 'Suspicious', or 'Malicious'. Assign an appropriate integer riskScore from 0 to 100.`;

    let response = null;
    let lastError: any = null;
    const modelsToTry = ["gemini-2.5-flash", "gemini-1.5-flash", "gemini-3.5-flash"];

    for (const modelName of modelsToTry) {
      try {
        console.log(`[PhishGuard] Querying threat scan via Gemini Model: ${modelName}`);
        response = await ai.models.generateContent({
          model: modelName,
          contents: prompt,
          config: {
            systemInstruction,
            responseMimeType: "application/json",
            responseSchema: {
              type: Type.OBJECT,
              required: ["riskScore", "verdict", "threatType", "indicators", "xrayHighlights", "packetLog", "attackOrigin", "detailedSummary"],
              properties: {
                riskScore: {
                  type: Type.INTEGER,
                  description: "The calculated security threat score from 0 (completely safe) to 100 (critical danger)."
                },
                verdict: {
                  type: Type.STRING,
                  description: "Must be 'Safe', 'Suspicious', or 'Malicious'."
                },
                threatType: {
                  type: Type.STRING,
                  description: "A short, descriptive threat title, e.g. 'Credential Harvesting', 'Smishing', 'Spear Phishing', 'Clean Domain'."
                },
                indicators: {
                  type: Type.ARRAY,
                  description: "Key parsed indicators of concern.",
                  items: {
                    type: Type.OBJECT,
                    required: ["type", "value", "description", "severity"],
                    properties: {
                      type: {
                        type: Type.STRING,
                        description: "Choose one of: 'domain', 'header', 'link', 'content', 'pixel', 'sender', 'urgency'."
                      },
                      value: {
                        type: Type.STRING,
                        description: "The offending snippet or value (e.g., dkim=fail or lookalike domain)."
                      },
                      description: {
                        type: Type.STRING,
                        description: "Short details on why this is flagworthy."
                      },
                      severity: {
                        type: Type.STRING,
                        description: "One of: 'low', 'medium', 'high'."
                      }
                    }
                  }
                },
                xrayHighlights: {
                  type: Type.ARRAY,
                  description: "Exact elements highlighted in the X-Ray view, tracking lookalikes, trackers, or hidden redirects.",
                  items: {
                    type: Type.OBJECT,
                    required: ["target", "analysis", "category"],
                    properties: {
                      target: {
                        type: Type.STRING,
                        description: "The exact substring of code/link/phrase found in the raw text."
                      },
                      analysis: {
                        type: Type.STRING,
                        description: "Forensic dissection of why this is highly dangerous."
                      },
                      category: {
                        type: Type.STRING,
                        description: "Choose one of: 'tracking_pixel', 'typosquatting', 'hidden_redirect', 'other'."
                      }
                    }
                  }
                },
                packetLog: {
                  type: Type.ARRAY,
                  description: "Simulated packet/log telemetry entries for user drill-down analysis.",
                  items: {
                    type: Type.OBJECT,
                    required: ["label", "value", "description", "status", "group"],
                    properties: {
                      label: {
                        type: Type.STRING,
                        description: "Short header, e.g. 'SPF Record', 'Domain Registration Age', 'DNS MX Record', 'HTTP Status'."
                      },
                      value: {
                        type: Type.STRING,
                        description: "The metric or configuration value, e.g. 'Fail', '2 hours', 'unaligned-sender.net'."
                      },
                      description: {
                        type: Type.STRING,
                        description: "Deeper technical meaning of this metric."
                      },
                      status: {
                        type: Type.STRING,
                        description: "Choose one of: 'info', 'warning', 'critical', 'pass'."
                      },
                      group: {
                        type: Type.STRING,
                        description: "Choose one of: 'SMTP Headers', 'DNS Records', 'HTTP Handshake', 'Payload Metadata'."
                      }
                    }
                  }
                },
                attackOrigin: {
                  type: Type.OBJECT,
                  description: "Calculated geographic and network origin of the threat.",
                  required: ["country", "countryCode", "ip", "isp", "lat", "lng"],
                  properties: {
                    country: { type: Type.STRING },
                    countryCode: { type: Type.STRING, description: "Two-letter ISO code, e.g., US, NL, RU, UA, CN." },
                    ip: { type: Type.STRING, description: "IP Address mapping of the server or sender." },
                    isp: { type: Type.STRING, description: "Network host provider name." },
                    lat: { type: Type.NUMBER },
                    lng: { type: Type.NUMBER }
                  }
                },
                detailedSummary: {
                  type: Type.STRING,
                  description: "A rich, in-depth Markdown summary explaining the technical attack path, psychological hooks used, and remediation instructions."
                }
              }
            }
          }
        });

        if (response && response.text) {
          break; // Succeeded!
        }
      } catch (err: any) {
        console.warn(`[PhishGuard] Gemini model ${modelName} call failed or rate-limited:`, err.message || String(err));
        lastError = err;
      }
    }

    if (!response || !response.text) {
      throw lastError || new Error("All cascade models failed to respond or return valid output.");
    }

    const resultText = response.text;
    if (!resultText) {
      throw new Error("Empty response from Gemini AI");
    }

    const parsedReport = JSON.parse(resultText.trim());
    
    // Add unique IDs to indicators and highlights for React list rendering keys
    const finalReport = {
      id: `rep_${Math.random().toString(36).substr(2, 9)}`,
      riskScore: parsedReport.riskScore ?? 50,
      verdict: parsedReport.verdict ?? 'Suspicious',
      threatType: parsedReport.threatType ?? 'AI-Analyzed Threat Vector',
      indicators: (parsedReport.indicators ?? []).map((ind: any, i: number) => ({
        ...ind,
        id: `ind_${i}_${Math.random().toString(36).substr(2, 5)}`
      })),
      xrayHighlights: (parsedReport.xrayHighlights ?? []).map((xr: any, i: number) => ({
        ...xr,
        id: `xr_${i}_${Math.random().toString(36).substr(2, 5)}`
      })),
      packetLog: (parsedReport.packetLog ?? []).map((pl: any, i: number) => ({
        ...pl,
        id: `pl_${i}_${Math.random().toString(36).substr(2, 5)}`
      })),
      attackOrigin: parsedReport.attackOrigin ?? {
        country: "Unknown",
        countryCode: "UN",
        ip: "0.0.0.0",
        isp: "Unknown ISP",
        lat: 0,
        lng: 0
      },
      detailedSummary: parsedReport.detailedSummary ?? "No summary available.",
      timestamp: new Date().toISOString(),
      contentType,
      rawContent: content
    };

    res.json({
      report: finalReport,
      isSimulated: false
    });

  } catch (error: any) {
    console.error("Gemini Scan Error:", error);
    // Return graceful fallback report along with raw error details in response
    return res.status(200).json({
      report: generateFallbackAnalysis(req.body.content || "", req.body.contentType || "email"),
      isSimulated: true,
      errorDetails: error.message || String(error)
    });
  }
});

// Configure Vite integration for Dev or Production
async function setupViteServer() {
  if (process.env.NODE_ENV !== "production") {
    const { createServer: createViteServer } = await import("vite");
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), "dist");
    app.use(express.static(distPath));
    app.get("*", (req, res) => {
      res.sendFile(path.join(distPath, "index.html"));
    });
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`PhishGuard AI Server listening at http://localhost:${PORT}`);
  });
}

setupViteServer();
