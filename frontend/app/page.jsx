'use client';

import { useState, useEffect } from 'react';
import styles from './page.module.css';

export default function SecuritySuite() {
  const [activeTab, setActiveTab] = useState('scanner');
  
  // Scanner State
  const [file, setFile] = useState(null);
  const [isScanning, setIsScanning] = useState(false);
  const [result, setResult] = useState(null);

  // Network State
  const [networkData, setNetworkData] = useState([]);
  const [isFetchingNetwork, setIsFetchingNetwork] = useState(false);

  // Rust Engine State
  const [rustPath, setRustPath] = useState('./');
  const [isRustScanning, setIsRustScanning] = useState(false);
  const [rustLogs, setRustLogs] = useState([]);

  // Privacy Cleaner State
  const [isCleaningPrivacy, setIsCleaningPrivacy] = useState(false);
  const [privacyResult, setPrivacyResult] = useState(null);

  // Drivers State
  const [isScanningDrivers, setIsScanningDrivers] = useState(false);
  const [driversList, setDriversList] = useState([]);

  // Vulnerability State
  const [isScanningVulns, setIsScanningVulns] = useState(false);
  const [vulnResult, setVulnResult] = useState(null);

  // --- 1. AI SCANNER LOGIC ---
  const handleFileDrop = (e) => {
    e.preventDefault();
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      setFile(e.dataTransfer.files[0]);
    }
  };

  const handleFileChange = (e) => {
    if (e.target.files && e.target.files[0]) {
      setFile(e.target.files[0]);
    }
  };

  const startScan = async () => {
    if (!file) return;
    setIsScanning(true);
    setResult(null);

    const formData = new FormData();
    formData.append('file', file);

    try {
      const response = await fetch('http://localhost:8000/api/scan', {
        method: 'POST',
        body: formData,
      });
      const data = await response.json();
      setResult(data.data);
    } catch (error) {
      console.error('Scan error:', error);
      setResult({ status: 'error', message: 'Failed to connect to Python AI backend' });
    } finally {
      setIsScanning(false);
    }
  };

  // --- 2. NETWORK LOGIC ---
  const fetchNetworkData = async () => {
    setIsFetchingNetwork(true);
    try {
      const response = await fetch('http://localhost:8000/api/network');
      const json = await response.json();
      if (json.success) {
        setNetworkData(json.data);
      }
    } catch (e) {
      console.error('Error fetching network:', e);
    } finally {
      setIsFetchingNetwork(false);
    }
  };

  useEffect(() => {
    let interval;
    if (activeTab === 'network') {
      fetchNetworkData();
      interval = setInterval(fetchNetworkData, 3000);
    }
    return () => clearInterval(interval);
  }, [activeTab]);

  // --- 3. RUST ENGINE SCAN LOGIC ---
  const startRustScan = async () => {
    setIsRustScanning(true);
    setRustLogs([]);
    try {
      const res = await fetch('http://localhost:8000/api/rust/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ path: rustPath }),
      });
      const json = await res.json();
      if (json.success) {
        setRustLogs(json.data);
      } else {
        setRustLogs([{ status: 'error', message: json.error }]);
      }
    } catch (err) {
      console.error('Rust scan error:', err);
      setRustLogs([{ status: 'error', message: 'Could not connect to Rust Engine backend' }]);
    } finally {
      setIsRustScanning(false);
    }
  };

  // --- 4. PRIVACY CLEANER LOGIC ---
  const runPrivacyCleaner = async () => {
    setIsCleaningPrivacy(true);
    setPrivacyResult(null);
    try {
      const res = await fetch('http://localhost:8000/api/privacy/clean', { method: 'POST' });
      const json = await res.json();
      if (json.success) {
        setPrivacyResult(json.data);
      }
    } catch (e) {
      console.error('Privacy clean error:', e);
    } finally {
      setIsCleaningPrivacy(false);
    }
  };

  // --- 5. DRIVER UPDATER LOGIC ---
  const scanDrivers = async () => {
    setIsScanningDrivers(true);
    try {
      const res = await fetch('http://localhost:8000/api/drivers/scan');
      const json = await res.json();
      if (json.success) {
        setDriversList(json.data);
      }
    } catch (e) {
      console.error('Drivers scan error:', e);
    } finally {
      setIsScanningDrivers(false);
    }
  };

  // --- 6. VULNERABILITY SCANNER LOGIC ---
  const scanVulnerabilities = async () => {
    setIsScanningVulns(true);
    try {
      const res = await fetch('http://localhost:8000/api/vulnerabilities/scan');
      const json = await res.json();
      if (json.success) {
        setVulnResult(json.data);
      }
    } catch (e) {
      console.error('Vulnerability scan error:', e);
    } finally {
      setIsScanningVulns(false);
    }
  };

  return (
    <main className={styles.container}>
      <header className={styles.header}>
        <h1>AI Security Suite</h1>
        <p>Hybrid Python & Rust Multi-Engine Security System</p>
      </header>

      <div className={styles.tabsMenu}>
        <button 
          className={`${styles.tabBtn} ${activeTab === 'scanner' ? styles.activeTab : ''}`}
          onClick={() => setActiveTab('scanner')}
        >
          🛡️ AI Scanner
        </button>
        <button 
          className={`${styles.tabBtn} ${activeTab === 'rust' ? styles.activeTab : ''}`}
          onClick={() => setActiveTab('rust')}
        >
          🦀 Rust Engine
        </button>
        <button 
          className={`${styles.tabBtn} ${activeTab === 'network' ? styles.activeTab : ''}`}
          onClick={() => setActiveTab('network')}
        >
          🌐 Network
        </button>
        <button 
          className={`${styles.tabBtn} ${activeTab === 'privacy' ? styles.activeTab : ''}`}
          onClick={() => setActiveTab('privacy')}
        >
          🧹 Privacy
        </button>
        <button 
          className={`${styles.tabBtn} ${activeTab === 'drivers' ? styles.activeTab : ''}`}
          onClick={() => setActiveTab('drivers')}
        >
          🚗 Drivers
        </button>
        <button 
          className={`${styles.tabBtn} ${activeTab === 'vuln' ? styles.activeTab : ''}`}
          onClick={() => setActiveTab('vuln')}
        >
          🔒 Audits
        </button>
      </div>

      <div className={styles.dashboard}>
        {/* TAB 1: AI SCANNER */}
        {activeTab === 'scanner' && (
          <div className={styles.tabContent}>
            <div 
              className={`${styles.dropzone} ${file ? styles.active : ''}`}
              onDragOver={(e) => e.preventDefault()}
              onDrop={handleFileDrop}
            >
              <input 
                type="file" 
                id="fileInput" 
                className={styles.fileInput} 
                onChange={handleFileChange}
              />
              <label htmlFor="fileInput" className={styles.dropLabel}>
                {file ? (
                  <div className={styles.fileInfo}>
                    <span className={styles.fileName}>{file.name}</span>
                    <span className={styles.fileSize}>{(file.size / 1024).toFixed(2)} KB</span>
                  </div>
                ) : (
                  <div className={styles.uploadPrompt}>
                    <span className={styles.icon}>+</span>
                    <p>Drag & Drop a file here, or click to browse for AI static scan</p>
                  </div>
                )}
              </label>
            </div>

            <button 
              className={`${styles.scanButton} ${(isScanning || !file) ? styles.disabled : ''}`} 
              onClick={startScan}
              disabled={!file || isScanning}
            >
              {isScanning ? 'Analyzing Neural Context...' : 'Initiate AI Neural Scan'}
            </button>

            {isScanning && (
              <div className={styles.scanningAnim}>
                <div className={styles.radar}></div>
                <p>Evaluating threat probability with Random Forest & Isolation Forest...</p>
              </div>
            )}

            {result && (
              <div className={`${styles.results} ${styles[result.status]}`}>
                <h2>Scan Report</h2>
                <div className={styles.statsGrid}>
                  <div className={styles.statBox}>
                    <span className={styles.statLabel}>Status</span>
                    <span className={styles.statValue}>{result.status?.toUpperCase()}</span>
                  </div>
                  <div className={styles.statBox}>
                    <span className={styles.statLabel}>Threat Content</span>
                    <span className={styles.statValue}>{result.threatScore}%</span>
                  </div>
                  <div className={styles.statBox}>
                    <span className={styles.statLabel}>Entropy</span>
                    <span className={styles.statValue}>{result.entropy}</span>
                  </div>
                </div>
                
                {result.heuristics && (
                  <div className={styles.reasons}>
                    <h3>Detection Factors</h3>
                    <ul>
                      {result.heuristics.map((h, i) => <li key={i}>{h}</li>)}
                    </ul>
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {/* TAB 2: RUST ENGINE SCANNER */}
        {activeTab === 'rust' && (
          <div className={styles.tabContent}>
            <div className={styles.actionBox}>
              <h2>🦀 Rust Multi-Threaded Engine</h2>
              <p style={{ color: '#94a3b8', marginBottom: '1.2rem' }}>
                High-performance parallel scanning built in Rust. Calculates Shannon entropy and checks executable signatures.
              </p>
              <input 
                type="text" 
                className={styles.pathInput}
                value={rustPath}
                onChange={(e) => setRustPath(e.target.value)}
                placeholder="Enter folder or directory path to scan (e.g., ./ or C:\)"
              />
              <button 
                className={styles.actionBtn} 
                onClick={startRustScan}
                disabled={isRustScanning}
              >
                {isRustScanning ? '⚡ Rust Engine Scanning...' : '🚀 Execute High-Speed Rust Scan'}
              </button>

              {rustLogs.length > 0 && (
                <div className={styles.rustLogBox}>
                  {rustLogs.map((log, idx) => (
                    <div key={idx} className={styles.rustLogItem}>
                      {log.status === 'scanning' && <span>🔍 Scanning: {log.file} ({log.progress?.toFixed(1)}%)</span>}
                      {log.status === 'threat_found' && <span style={{ color: '#ef4444' }}>🚨 THREAT: {log.file} | Score: {log.score} | Reason: {log.reason}</span>}
                      {log.status === 'complete' && <span style={{ color: '#10b981' }}>✅ Complete! Scanned {log.total_files} files, {log.threats_found} threats found in {log.elapsed_ms}ms</span>}
                      {log.status === 'error' && <span style={{ color: '#f59e0b' }}>⚠️ {log.message}</span>}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}

        {/* TAB 3: NETWORK MONITOR */}
        {activeTab === 'network' && (
          <div className={styles.tabContent}>
            <div className={styles.networkHeader}>
              <div className={styles.networkTitle}>
                <h2>Active Connections</h2>
                <span className={styles.connCount}>{networkData.length} processes</span>
              </div>
              <button 
                className={styles.refreshBtn} 
                onClick={fetchNetworkData}
                disabled={isFetchingNetwork}
              >
                {isFetchingNetwork ? '↻' : 'Refresh'}
              </button>
            </div>
            
            <div className={styles.tableWrapper}>
              <table className={styles.netTable}>
                <thead>
                  <tr>
                    <th>Process</th>
                    <th>PID</th>
                    <th>Protocol</th>
                    <th>Local IP:Port</th>
                    <th>Remote IP:Port</th>
                    <th>Status</th>
                    <th>Risk AI</th>
                  </tr>
                </thead>
                <tbody>
                  {networkData.map(conn => (
                    <tr key={conn.id}>
                      <td className={styles.processCell}>
                        <span className={styles.processIcon}>⚙️</span>
                        {conn.name.length > 20 ? conn.name.substring(0, 20) + '...' : conn.name}
                      </td>
                      <td className={styles.fadedText}>{conn.pid}</td>
                      <td>{conn.protocol}</td>
                      <td className={styles.fadedText}>{conn.localAddress}</td>
                      <td className={styles.fadedText}>{conn.remoteAddress}</td>
                      <td>
                        <span className={`${styles.statusBadge} ${conn.status === 'ESTABLISHED' ? styles.statusEst : styles.statusListen}`}>
                          {conn.status}
                        </span>
                      </td>
                      <td className={styles.riskCell}>
                        <span className={`${styles.riskBadge} ${styles['risk'+conn.risk]}`}>
                          {conn.risk}
                        </span>
                      </td>
                    </tr>
                  ))}
                  {networkData.length === 0 && (
                    <tr>
                      <td colSpan="7" className={styles.emptyTable}>
                        {isFetchingNetwork ? 'Scanning network...' : 'No connections detected.'}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* TAB 4: PRIVACY CLEANER */}
        {activeTab === 'privacy' && (
          <div className={styles.tabContent}>
            <div className={styles.actionBox}>
              <h2>🧹 Privacy & System Garbage Cleaner</h2>
              <p style={{ color: '#94a3b8', marginBottom: '1.5rem' }}>
                Cleans temporary files, system caches, browser residual traces, and junk data.
              </p>
              <button 
                className={styles.actionBtn} 
                onClick={runPrivacyCleaner}
                disabled={isCleaningPrivacy}
              >
                {isCleaningPrivacy ? 'Cleaning System Garbage...' : '🧹 Start Deep Privacy Clean'}
              </button>

              {privacyResult && (
                <div className={styles.gridCards}>
                  <div className={styles.featureCard}>
                    <span className={styles.cardIcon}>🗑️</span>
                    <h3>Files Deleted</h3>
                    <p style={{ fontSize: '1.8rem', fontWeight: 'bold', color: '#60a5fa' }}>{privacyResult.deletedCount}</p>
                  </div>
                  <div className={styles.featureCard}>
                    <span className={styles.cardIcon}>💾</span>
                    <h3>Space Freed</h3>
                    <p style={{ fontSize: '1.8rem', fontWeight: 'bold', color: '#10b981' }}>{privacyResult.mbFreed} MB</p>
                  </div>
                </div>
              )}
            </div>
          </div>
        )}

        {/* TAB 5: DRIVER UPDATER */}
        {activeTab === 'drivers' && (
          <div className={styles.tabContent}>
            <div className={styles.networkHeader}>
              <div className={styles.networkTitle}>
                <h2>🚗 System Drivers & Controllers</h2>
              </div>
              <button 
                className={styles.actionBtn} 
                onClick={scanDrivers}
                disabled={isScanningDrivers}
              >
                {isScanningDrivers ? 'Scanning Drivers...' : '🔍 Audit System Drivers'}
              </button>
            </div>

            <div className={styles.gridCards}>
              {driversList.map((driver, i) => (
                <div key={i} className={styles.featureCard}>
                  <span className={styles.cardIcon}>⚙️</span>
                  <h3>{driver.name}</h3>
                  <p style={{ color: '#94a3b8', fontSize: '0.9rem' }}>Type: {driver.type?.toUpperCase()} | Ver: {driver.current_version}</p>
                  <span className={`${styles.riskBadge} ${driver.status === 'outdated' ? styles.riskMEDIO : styles.statusEst}`}>
                    {driver.status === 'outdated' ? '⚠️ Update Available' : '✅ Up to Date'}
                  </span>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* TAB 6: VULNERABILITY SCANNER */}
        {activeTab === 'vuln' && (
          <div className={styles.tabContent}>
            <div className={styles.actionBox}>
              <h2>🔒 Vulnerability & Patch Auditor</h2>
              <p style={{ color: '#94a3b8', marginBottom: '1.5rem' }}>
                Audits OS updates, missing security patches, and vulnerable software installations.
              </p>
              <button 
                className={styles.actionBtn} 
                onClick={scanVulnerabilities}
                disabled={isScanningVulns}
              >
                {isScanningVulns ? 'Auditing Security Patches...' : '🔍 Audit Vulnerabilities'}
              </button>

              {vulnResult && (
                <div className={styles.gridCards}>
                  <div className={styles.featureCard}>
                    <span className={styles.cardIcon}>🪟</span>
                    <h3>OS Update Status</h3>
                    <p style={{ color: vulnResult.patchesOk ? '#10b981' : '#f59e0b' }}>
                      {vulnResult.patchesOk ? '✅ Windows HotFixes Checked' : '⚠️ Missing Patches'}
                    </p>
                  </div>
                  {vulnResult.apps?.map((app, idx) => (
                    <div key={idx} className={styles.featureCard}>
                      <span className={styles.cardIcon}>📦</span>
                      <h3>{app.name}</h3>
                      <p style={{ color: '#94a3b8' }}>Status: {app.status}</p>
                      <span className={`${styles.riskBadge} ${app.risk === 'BAJO' ? styles.statusEst : styles.riskMEDIO}`}>
                        Risk: {app.risk}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </main>
  );
}
