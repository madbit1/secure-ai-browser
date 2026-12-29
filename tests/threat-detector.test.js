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
});
