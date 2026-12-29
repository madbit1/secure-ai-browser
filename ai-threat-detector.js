/**
 * Advanced AI Threat Detection System
 * Detects dangerous websites, phishing, malware, and adjusts protection levels
 */

class AIThreatDetector {
    constructor() {
        this.protectionLevel = 'MEDIUM'; // LOW, MEDIUM, HIGH, MAXIMUM
        this.threatDatabase = new Map();
        this.fingerprintingPatterns = new Set();
        this.malwarePatterns = new Set();
        this.phishingPatterns = new Set();
        this.trackingPatterns = new Set();
        
        this.initializeThreatDatabase();
        this.initializePatterns();
    }

    initializeThreatDatabase() {
        // Trusted domains whitelist
        this.trustedDomains = new Set([
            'google.com',
            'google.co.uk',
            'youtube.com',
            'facebook.com',
            'amazon.com',
            'microsoft.com',
            'apple.com',
            'wikipedia.org',
            'github.com',
            'stackoverflow.com',
            'reddit.com',
            'twitter.com',
            'linkedin.com',
            'netflix.com',
            'bbc.com',
            'cnn.com'
        ]);

        // Known dangerous domains and patterns
        const dangerousDomains = [
            'malware-test.com',
            'phishing-example.org',
            'fake-bank.net',
            'suspicious-download.info',
            '*.malicious.com',
            '*.phishing.org'
        ];

        dangerousDomains.forEach(domain => {
            this.threatDatabase.set(domain, {
                type: 'MALWARE',
                severity: 'HIGH',
                description: 'Known malicious domain',
                blocked: true
            });
        });
    }

    initializePatterns() {
        // Fingerprinting detection patterns
        this.fingerprintingPatterns.add('canvas.toDataURL');
        this.fingerprintingPatterns.add('navigator.plugins');
        this.fingerprintingPatterns.add('screen.width');
        this.fingerprintingPatterns.add('navigator.userAgent');
        this.fingerprintingPatterns.add('AudioContext');
        this.fingerprintingPatterns.add('WebGLRenderingContext');
        this.fingerprintingPatterns.add('navigator.hardwareConcurrency');
        this.fingerprintingPatterns.add('navigator.deviceMemory');

        // Malware patterns (very specific to avoid false positives)
        this.malwarePatterns.add('eval(unescape(');
        this.malwarePatterns.add('document.write(unescape(');
        this.malwarePatterns.add('setTimeout(eval(');
        this.malwarePatterns.add('setInterval(eval(');
        this.malwarePatterns.add('Function(unescape(');
        this.malwarePatterns.add('eval(atob(');

        // Phishing patterns
        this.phishingPatterns.add('urgent security alert');
        this.phishingPatterns.add('verify your account');
        this.phishingPatterns.add('suspended account');
        this.phishingPatterns.add('click here immediately');
        this.phishingPatterns.add('limited time offer');

        // Tracking patterns
        this.trackingPatterns.add('google-analytics.com');
        this.trackingPatterns.add('facebook.com/tr');
        this.trackingPatterns.add('doubleclick.net');
        this.trackingPatterns.add('amazon-adsystem.com');
    }

    /**
     * Comprehensive website analysis
     */
    async analyzeWebsite(url, content = '', scripts = []) {
        const analysis = {
            url,
            timestamp: new Date().toISOString(),
            threats: [],
            protectionLevel: this.protectionLevel,
            blocked: false,
            warnings: []
        };

        // 1. Domain reputation check
        const domainThreats = this.checkDomainReputation(url);
        analysis.threats.push(...domainThreats);

        // 2. Content analysis
        const contentThreats = this.analyzeContent(content);
        analysis.threats.push(...contentThreats);

        // 3. Script analysis
        const scriptThreats = this.analyzeScripts(scripts);
        analysis.threats.push(...scriptThreats);

        // 4. Fingerprinting detection
        const fingerprintingThreats = this.detectFingerprinting(content, scripts);
        analysis.threats.push(...fingerprintingThreats);

        // 5. Determine final protection level
        analysis.protectionLevel = this.calculateProtectionLevel(analysis.threats);
        analysis.blocked = this.shouldBlockWebsite(analysis.threats);

        return analysis;
    }

    /**
     * Check domain reputation against threat database
     */
    checkDomainReputation(url) {
        const threats = [];
        const domain = new URL(url).hostname;

        // Skip analysis for trusted domains
        if (this.isTrustedDomain(domain)) {
            return threats; // Return empty threats array for trusted sites
        }

        // Direct domain match
        if (this.threatDatabase.has(domain)) {
            threats.push({
                type: 'DOMAIN_REPUTATION',
                severity: 'HIGH',
                description: `Known malicious domain: ${domain}`,
                domain
            });
        }

        // Wildcard pattern matching — both explicit *.entries and
        // subdomains of directly-listed malicious domains
        for (const [pattern, threat] of this.threatDatabase.entries()) {
            const baseDomain = pattern.startsWith('*.') ? pattern.substring(2) : pattern;
            if (domain !== baseDomain && domain.endsWith('.' + baseDomain)) {
                threats.push({
                    type: 'DOMAIN_PATTERN',
                    severity: threat.severity,
                    description: `Matches suspicious pattern: ${pattern}`,
                    domain
                });
            }
        }

        // Check for suspicious TLDs
        const suspiciousTlds = ['.tk', '.ml', '.ga', '.cf', '.biz'];
        if (suspiciousTlds.some(tld => domain.endsWith(tld))) {
            threats.push({
                type: 'SUSPICIOUS_TLD',
                severity: 'MEDIUM',
                description: `Suspicious top-level domain: ${domain}`,
                domain
            });
        }

        return threats;
    }

    /**
     * Analyze page content for threats
     */
    analyzeContent(content) {
        const threats = [];

        // Phishing detection
        for (const pattern of this.phishingPatterns) {
            if (content.toLowerCase().includes(pattern)) {
                threats.push({
                    type: 'PHISHING',
                    severity: 'HIGH',
                    description: `Potential phishing content detected: "${pattern}"`,
                    pattern
                });
            }
        }

        // Check for suspicious forms
        if (content.includes('<form') && content.includes('password')) {
            const hasHttps = content.includes('https://');
            if (!hasHttps) {
                threats.push({
                    type: 'INSECURE_FORM',
                    severity: 'HIGH',
                    description: 'Password form on non-HTTPS connection',
                });
            }
        }

        // Check for hidden iframes
        const iframeRegex = /<iframe[^>]*style[^>]*display\s*:\s*none/gi;
        if (iframeRegex.test(content)) {
            threats.push({
                type: 'HIDDEN_IFRAME',
                severity: 'MEDIUM',
                description: 'Hidden iframe detected - potential malware injection',
            });
        }

        return threats;
    }

    /**
     * Analyze JavaScript for malicious patterns
     */
    analyzeScripts(scripts) {
        const threats = [];

        scripts.forEach((script, index) => {
            // Malware pattern detection
            for (const pattern of this.malwarePatterns) {
                if (script.includes(pattern)) {
                    threats.push({
                        type: 'MALWARE_SCRIPT',
                        severity: 'HIGH',
                        description: `Suspicious script pattern: ${pattern}`,
                        scriptIndex: index,
                        pattern
                    });
                }
            }

            // Obfuscated code detection
            const obfuscationScore = this.calculateObfuscationScore(script);
            if (obfuscationScore > 0.7) {
                threats.push({
                    type: 'OBFUSCATED_CODE',
                    severity: 'MEDIUM',
                    description: `Highly obfuscated JavaScript detected (score: ${obfuscationScore})`,
                    scriptIndex: index
                });
            }

            // Dynamic code execution
            if (script.includes('eval(') || script.includes('Function(')) {
                threats.push({
                    type: 'DYNAMIC_EXECUTION',
                    severity: 'HIGH',
                    description: 'Dynamic code execution detected',
                    scriptIndex: index
                });
            }
        });

        return threats;
    }

    /**
     * Detect fingerprinting attempts
     */
    detectFingerprinting(content, scripts) {
        const threats = [];
        const allCode = content + scripts.join('\n');

        let fingerprintingScore = 0;
        const detectedMethods = [];

        for (const pattern of this.fingerprintingPatterns) {
            if (allCode.includes(pattern)) {
                fingerprintingScore += 0.15;
                detectedMethods.push(pattern);
            }
        }

        if (fingerprintingScore > 0.3) {
            threats.push({
                type: 'FINGERPRINTING',
                severity: fingerprintingScore > 0.6 ? 'HIGH' : 'MEDIUM',
                description: `Browser fingerprinting detected (score: ${fingerprintingScore.toFixed(2)})`,
                methods: detectedMethods,
                score: fingerprintingScore
            });
        }

        return threats;
    }

    /**
     * Check if domain is trusted
     */
    isTrustedDomain(domain) {
        // Check exact match
        if (this.trustedDomains.has(domain)) {
            return true;
        }
        
        // Check if it's a subdomain of a trusted domain
        for (const trustedDomain of this.trustedDomains) {
            if (domain.endsWith('.' + trustedDomain)) {
                return true;
            }
        }
        
        return false;
    }

    /**
     * Calculate obfuscation score for JavaScript
     */
    calculateObfuscationScore(script) {
        let score = 0;

        // Check for hex encoding
        const hexMatches = script.match(/\\x[0-9a-fA-F]{2}/g);
        if (hexMatches && hexMatches.length > 10) score += 0.3;

        // Check for unicode encoding
        const unicodeMatches = script.match(/\\u[0-9a-fA-F]{4}/g);
        if (unicodeMatches && unicodeMatches.length > 5) score += 0.2;

        // Check for excessive string concatenation
        const concatMatches = script.match(/\+\s*["']/g);
        if (concatMatches && concatMatches.length > 20) score += 0.2;

        // Check for very long variable names (random)
        const longVarMatches = script.match(/[a-zA-Z_$][a-zA-Z0-9_$]{20,}/g);
        if (longVarMatches && longVarMatches.length > 5) score += 0.2;

        // Check for excessive use of charAt
        const charAtMatches = script.match(/\.charAt\(/g);
        if (charAtMatches && charAtMatches.length > 10) score += 0.1;

        return Math.min(score, 1.0);
    }

    /**
     * Calculate appropriate protection level based on threats
     */
    calculateProtectionLevel(threats) {
        let maxSeverity = 'LOW';
        let highSeverityCount = 0;
        let mediumSeverityCount = 0;

        threats.forEach(threat => {
            if (threat.severity === 'HIGH') {
                highSeverityCount++;
                maxSeverity = 'HIGH';
            } else if (threat.severity === 'MEDIUM') {
                mediumSeverityCount++;
                if (maxSeverity === 'LOW') {
                    maxSeverity = 'MEDIUM';
                }
            }
        });

        // More reasonable adaptive protection logic
        if (highSeverityCount >= 3) {
            return 'MAXIMUM';
        } else if (highSeverityCount >= 1 || mediumSeverityCount >= 5) {
            return 'HIGH';
        } else if (mediumSeverityCount >= 2) {
            return 'MEDIUM';
        }

        return 'LOW';
    }

    /**
     * Determine if website should be blocked
     */
    shouldBlockWebsite(threats) {
        // Only block if there are multiple HIGH severity threats or specific dangerous patterns
        const highSeverityThreats = threats.filter(t => t.severity === 'HIGH');
        
        return threats.some(threat => 
            threat.type === 'DOMAIN_REPUTATION' ||
            (threat.type === 'MALWARE_SCRIPT' && highSeverityThreats.length >= 2) ||
            (threat.type === 'PHISHING' && threat.severity === 'HIGH')
        );
    }

    /**
     * Generate protection recommendations
     */
    generateRecommendations(analysis) {
        const recommendations = [];

        if (analysis.protectionLevel === 'MAXIMUM') {
            recommendations.push('Enable all security features');
            recommendations.push('Block all third-party scripts');
            recommendations.push('Disable JavaScript execution');
            recommendations.push('Force HTTPS-only mode');
        } else if (analysis.protectionLevel === 'HIGH') {
            recommendations.push('Enable enhanced tracking protection');
            recommendations.push('Block fingerprinting attempts');
            recommendations.push('Scan all downloads');
        } else if (analysis.protectionLevel === 'MEDIUM') {
            recommendations.push('Enable standard protection');
            recommendations.push('Monitor for suspicious activity');
        }

        return recommendations;
    }

    /**
     * Real-time threat monitoring
     */
    async monitorWebsite(url, callback) {
        setInterval(async () => {
            try {
                const analysis = await this.analyzeWebsite(url);
                if (analysis.threats.length > 0) {
                    callback(analysis);
                }
            } catch (error) {
                console.error('Threat monitoring error:', error);
            }
        }, 5000); // Check every 5 seconds
    }

    /**
     * Update threat database with new intelligence
     */
    updateThreatIntelligence(domain, threatInfo) {
        this.threatDatabase.set(domain, {
            ...threatInfo,
            timestamp: new Date().toISOString(),
            source: 'user_report'
        });
    }

    /**
     * Get current protection status
     */
    getProtectionStatus() {
        return {
            level: this.protectionLevel,
            threatsBlocked: this.threatDatabase.size,
            lastUpdate: new Date().toISOString(),
            features: {
                domainReputation: true,
                contentAnalysis: true,
                scriptAnalysis: true,
                fingerprintingDetection: true,
                phishingDetection: true,
                malwareDetection: true
            }
        };
    }
}

// Export for use in main process
if (typeof module !== 'undefined' && module.exports) {
    module.exports = AIThreatDetector;
}

// Global instance for renderer process
if (typeof window !== 'undefined') {
    window.AIThreatDetector = AIThreatDetector;
}
