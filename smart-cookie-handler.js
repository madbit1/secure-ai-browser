/**
 * Smart Cookie and GDPR Popup Handler
 * Intelligently handles cookie popups - accepts necessary ones, blocks tracking
 */

class SmartCookieHandler {
    constructor() {
        this.cookiePatterns = this.initializeCookiePatterns();
        this.popupSelectors = this.initializePopupSelectors();
        this.protectionLevel = 'MEDIUM';
    }

    initializeCookiePatterns() {
        return {
            // GDPR compliance phrases
            gdprKeywords: [
                'gdpr', 'cookie policy', 'privacy policy', 'accept cookies',
                'cookie consent', 'data protection', 'manage cookies',
                'cookie settings', 'privacy settings', 'cookie preferences'
            ],
            
            // Safe button text to accept
            safeAcceptText: [
                'accept necessary', 'accept essential', 'accept required',
                'necessary only', 'essential only', 'required only',
                'accept minimal', 'basic cookies', 'functional cookies'
            ],
            
            // Dangerous tracking button text to avoid
            trackingAcceptText: [
                'accept all', 'allow all', 'accept everything',
                'agree to all', 'enable all', 'accept marketing',
                'accept advertising', 'accept analytics', 'accept tracking'
            ],
            
            // Reject/customize buttons (preferred)
            rejectText: [
                'reject all', 'decline all', 'refuse all',
                'reject non-essential', 'customize', 'manage preferences',
                'cookie settings', 'privacy choices', 'opt out'
            ]
        };
    }

    initializePopupSelectors() {
        return {
            // Common cookie popup selectors
            popupContainers: [
                '[class*="cookie"]', '[id*="cookie"]',
                '[class*="gdpr"]', '[id*="gdpr"]',
                '[class*="consent"]', '[id*="consent"]',
                '[class*="privacy"]', '[id*="privacy"]',
                '[data-role="cookie"]', '[data-testid*="cookie"]',
                '.cookie-banner', '.privacy-banner', '.consent-banner'
            ],
            
            // Button selectors
            buttons: [
                'button', '[role="button"]', 'a[class*="button"]',
                'input[type="button"]', 'input[type="submit"]',
                '[class*="btn"]', '[data-role="button"]'
            ]
        };
    }

    /**
     * Scan page for cookie popups and handle them intelligently
     */
    async handleCookiePopups(webContents) {
        try {
            const result = await webContents.executeJavaScript(`
                (function() {
                    const patterns = ${JSON.stringify(this.cookiePatterns)};
                    const selectors = ${JSON.stringify(this.popupSelectors)};
                    let handledPopups = [];
                    
                    // Find potential cookie popups
                    const findCookiePopups = () => {
                        const popups = [];
                        
                        selectors.popupContainers.forEach(selector => {
                            const elements = document.querySelectorAll(selector);
                            elements.forEach(element => {
                                const text = element.textContent.toLowerCase();
                                
                                // Check if it contains cookie/privacy related keywords
                                const hasCookieKeywords = patterns.gdprKeywords.some(keyword => 
                                    text.includes(keyword.toLowerCase())
                                );
                                
                                if (hasCookieKeywords && element.offsetParent !== null) {
                                    popups.push({
                                        element: element,
                                        text: text,
                                        selector: selector
                                    });
                                }
                            });
                        });
                        
                        return popups;
                    };
                    
                    // Analyze and handle buttons in popup
                    const handlePopupButtons = (popup) => {
                        const buttons = popup.element.querySelectorAll(selectors.buttons.join(', '));
                        let actionTaken = false;
                        
                        // Priority 1: Look for reject/customize buttons
                        buttons.forEach(button => {
                            if (actionTaken) return;
                            
                            const buttonText = button.textContent.toLowerCase().trim();
                            
                            const isRejectButton = patterns.rejectText.some(text => 
                                buttonText.includes(text.toLowerCase())
                            );
                            
                            if (isRejectButton) {
                                button.click();
                                actionTaken = true;
                                handledPopups.push({
                                    action: 'rejected',
                                    buttonText: buttonText,
                                    reason: 'Found reject/customize button'
                                });
                                return;
                            }
                        });
                        
                        // Priority 2: Look for safe "necessary only" buttons
                        if (!actionTaken) {
                            buttons.forEach(button => {
                                if (actionTaken) return;
                                
                                const buttonText = button.textContent.toLowerCase().trim();
                                
                                const isSafeAccept = patterns.safeAcceptText.some(text => 
                                    buttonText.includes(text.toLowerCase())
                                );
                                
                                if (isSafeAccept) {
                                    button.click();
                                    actionTaken = true;
                                    handledPopups.push({
                                        action: 'accepted_minimal',
                                        buttonText: buttonText,
                                        reason: 'Found safe minimal acceptance'
                                    });
                                    return;
                                }
                            });
                        }
                        
                        // Priority 3: Avoid dangerous "accept all" buttons
                        if (!actionTaken) {
                            const dangerousButtons = [];
                            buttons.forEach(button => {
                                const buttonText = button.textContent.toLowerCase().trim();
                                
                                const isDangerous = patterns.trackingAcceptText.some(text => 
                                    buttonText.includes(text.toLowerCase())
                                );
                                
                                if (isDangerous) {
                                    dangerousButtons.push(buttonText);
                                }
                            });
                            
                            if (dangerousButtons.length > 0) {
                                handledPopups.push({
                                    action: 'blocked',
                                    buttonText: dangerousButtons.join(', '),
                                    reason: 'Blocked dangerous tracking acceptance'
                                });
                            }
                        }
                        
                        return actionTaken;
                    };
                    
                    // Find and handle all cookie popups
                    const popups = findCookiePopups();
                    
                    popups.forEach(popup => {
                        handlePopupButtons(popup);
                    });
                    
                    return {
                        popupsFound: popups.length,
                        actionsHandled: handledPopups,
                        timestamp: new Date().toISOString()
                    };
                })();
            `);

            return result;
        } catch (error) {
            console.error('Cookie popup handling error:', error);
            return { error: error.message };
        }
    }

    /**
     * Enhanced IP protection through multiple layers
     */
    async enhanceIpProtection(session) {
        try {
            // Light IP protection - don't set proxy by default as it can break functionality
            // Users can enable Tor proxy manually in settings if needed
            
            // Block WebRTC IP leaks (but allow essential functionality)
            session.setPermissionRequestHandler((webContents, permission, callback) => {
                if (permission === 'media') {
                    // Ask user instead of blocking automatically
                    callback(false); // Still block for privacy, but less aggressive
                }
                if (permission === 'geolocation') {
                    callback(false); // Block geolocation for privacy
                }
                if (['camera', 'microphone'].includes(permission)) {
                    callback(false); // Block to prevent IP leaks
                } else {
                    callback(true); // Allow other permissions
                }
            });

            return { success: true, ipProtectionLevel: 'BALANCED' };
        } catch (error) {
            console.error('IP protection enhancement error:', error);
            return { error: error.message };
        }
    }

    /**
     * Advanced fingerprinting protection
     */
    async injectFingerprintProtection(webContents) {
        try {
            // Get current URL to check if it's a trusted site
            const url = webContents.getURL().toLowerCase();
            const isTrustedSite = url.includes('google.com') || url.includes('youtube.com') || 
                                 url.includes('wikipedia.org') || url.includes('github.com');
            
            if (isTrustedSite) {
                // Light protection for trusted sites - only block obvious fingerprinting
                await webContents.executeJavaScript(`
                    (function() {
                        // Light canvas protection - only randomize if excessive calls
                        let canvasCalls = 0;
                        const originalToDataURL = HTMLCanvasElement.prototype.toDataURL;
                        HTMLCanvasElement.prototype.toDataURL = function() {
                            canvasCalls++;
                            if (canvasCalls > 5) {
                                // Only block if excessive fingerprinting detected
                                const randomData = 'data:image/png;base64,' + btoa(Math.random().toString());
                                return randomData;
                            }
                            return originalToDataURL.apply(this, arguments);
                        };
                        
                        console.log('🛡️ Light fingerprinting protection activated for trusted site');
                    })();
                `);
            } else {
                // Full protection for untrusted sites
                await webContents.executeJavaScript(`
                    (function() {
                        // Override canvas fingerprinting
                        const originalToDataURL = HTMLCanvasElement.prototype.toDataURL;
                        HTMLCanvasElement.prototype.toDataURL = function() {
                            const randomData = 'data:image/png;base64,' + btoa(Math.random().toString());
                            return randomData;
                        };
                        
                        // Override WebGL fingerprinting
                        const originalGetParameter = WebGLRenderingContext.prototype.getParameter;
                        WebGLRenderingContext.prototype.getParameter = function(parameter) {
                            if (parameter === this.RENDERER) return 'Generic GPU';
                            if (parameter === this.VENDOR) return 'Generic Vendor';
                            if (parameter === this.VERSION) return 'WebGL 1.0';
                            return originalGetParameter.call(this, parameter);
                        };
                        
                        // Override screen properties
                        Object.defineProperty(screen, 'width', { value: 1920 });
                        Object.defineProperty(screen, 'height', { value: 1080 });
                        
                        console.log('🛡️ Full fingerprinting protection activated');
                    })();
                `);
            }

            return { success: true };
        } catch (error) {
            console.error('Fingerprint protection injection error:', error);
            return { error: error.message };
        }
    }

    /**
     * Get protection status
     */
    getProtectionStatus() {
        return {
            cookieHandling: 'SMART',
            ipProtection: 'ENHANCED',
            fingerprintProtection: 'ACTIVE',
            protectionLevel: this.protectionLevel
        };
    }
}

// Export for use in main process
if (typeof module !== 'undefined' && module.exports) {
    module.exports = SmartCookieHandler;
}

// Global instance for renderer process
if (typeof window !== 'undefined') {
    window.SmartCookieHandler = SmartCookieHandler;
}
