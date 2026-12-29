
import { useState, useEffect } from 'react'
import axios from 'axios'
import { motion } from 'framer-motion'
import {
  ShieldCheck,
  ShieldAlert,
  Activity,
  Globe,
  LockKeyhole,
  Radar,
  Clock3,
  ArrowUpRight,
  Terminal,
  Zap,
  Menu,
  X,
  ChevronRight,
  CircleCheck,
  ScanSearch,
  LogOut, 
} from 'lucide-react'
import {
  AreaChart,
  Area,
  XAxis,
  Tooltip,
  ResponsiveContainer,
} from 'recharts'
import './App.css'
import Auth from './Auth'

// Backend API address
const API_BASE = 'https://phishguard-production-74b7f143.up.railway.app'

function App() {
  const [url, setUrl] = useState('')
  const [scanning, setScanning] = useState(false)
  const [message, setMessage] = useState('')
  const [scanError, setScanError] = useState(false)
  const [result, setResult] = useState(null)
  const [menuOpen, setMenuOpen] = useState(false)
  const [authUser, setAuthUser] = useState(null)
const [authLoading, setAuthLoading] = useState(true)

const [apiStatus, setApiStatus] = useState('Checking...')

const [dashboard, setDashboard] = useState({
  total_scans: 0,
  phishing_scans: 0,
  legitimate_scans: 0,
  phishing_percentage: 0,
  daily_activity: [],
  recent_scans: [],
})

const [dashboardLoading, setDashboardLoading] = useState(true)


// Protection Center states
const [trustedUrl, setTrustedUrl] = useState('')
const [blockedUrl, setBlockedUrl] = useState('')

const [trustedUrls, setTrustedUrls] = useState([])
const [blockedUrls, setBlockedUrls] = useState([])

// Add a trusted website
const addTrustedUrl = async (e) => {
  e.preventDefault()

  const value = trustedUrl.trim()
  if (!value) return

  try {
    const token = sessionStorage.getItem('phishguard_token')

    await axios.post(
      `${API_BASE}/api/protection/entries`,
      {
        url: value,
        entry_type: 'allowlist',
      },
      {
        headers: {
          Authorization: `Bearer ${token}`,
        },
      }
    )

    setTrustedUrl('')
    await fetchProtectionEntries()

  } catch (error) {
    alert(
      error.response?.data?.detail ||
      'Unable to add trusted website.'
    )
  }
}

// Add a flagged website
const addBlockedUrl = async (e) => {
  e.preventDefault()

  const value = blockedUrl.trim()
  if (!value) return

  try {
    const token = sessionStorage.getItem('phishguard_token')

    await axios.post(
      `${API_BASE}/api/protection/entries`,
      {
        url: value,
        entry_type: 'blocklist',
      },
      {
        headers: {
          Authorization: `Bearer ${token}`,
        },
      }
    )

    setBlockedUrl('')
    await fetchProtectionEntries()

  } catch (error) {
    alert(
      error.response?.data?.detail ||
      'Unable to flag website.'
    )
  }
}

// Remove a protection entry
const removeProtectionEntry = async (entryId) => {
  try {
    const token = sessionStorage.getItem('phishguard_token')

    await axios.delete(
      `${API_BASE}/api/protection/entries/${entryId}`,
      {
        headers: {
          Authorization: `Bearer ${token}`,
        },
      }
    )

    await fetchProtectionEntries()

  } catch (error) {
    alert(
      error.response?.data?.detail ||
      'Unable to remove website.'
    )
  }
}

// Save login details after successful authentication
const handleAuthenticated = (data) => {
  sessionStorage.setItem('phishguard_token', data.access_token)
  setAuthUser(data.user)
}

// Logout current user
const handleLogout = () => {
  sessionStorage.removeItem('phishguard_token')

  setAuthUser(null)
  setTrustedUrls([])
  setBlockedUrls([])
  setTrustedUrl('')
  setBlockedUrl('')
  setResult(null)
  setUrl('')
  setMessage('')

  setDashboard({
    total_scans: 0,
    phishing_scans: 0,
    legitimate_scans: 0,
    phishing_percentage: 0,
    daily_activity: [],
    recent_scans: [],
  })
}

// Fetch dashboard analytics for the logged-in user
const fetchDashboard = async () => {
  try {
    const token = sessionStorage.getItem('phishguard_token')

    const response = await axios.get(
      `${API_BASE}/api/dashboard/analytics`,
      {
        headers: {
          Authorization: `Bearer ${token}`,
        },
        timeout: 10000,
      }
    )

    setDashboard(response.data)
    setApiStatus('Connected')
  } catch (error) {
    console.error('Dashboard analytics error:', error)
  } finally {
    setDashboardLoading(false)
  }
}


// Fetch trusted and flagged URLs from MySQL
const fetchProtectionEntries = async () => {
  try {
    const token = sessionStorage.getItem('phishguard_token')

    const response = await axios.get(
      `${API_BASE}/api/protection/entries`,
      {
        headers: {
          Authorization: `Bearer ${token}`,
        },
        timeout: 10000,
      }
    )

    setTrustedUrls(response.data.allowlist || [])
    setBlockedUrls(response.data.blocklist || [])

  } catch (error) {
    console.error(
      'Protection entries error:',
      error.response?.data || error.message
    )
  }
}

// Verify an existing login session
useEffect(() => {
  const verifySession = async () => {
    const token = sessionStorage.getItem('phishguard_token')

    if (!token) {
      setAuthLoading(false)
      return
    }

    try {
      const response = await axios.get(
        `${API_BASE}/api/auth/me`,
        {
          headers: {
            Authorization: `Bearer ${token}`,
          },
          timeout: 10000,
        }
      )

      setAuthUser(response.data.user)
    } catch (error) {
      sessionStorage.removeItem('phishguard_token')
      setAuthUser(null)
    } finally {
      setAuthLoading(false)
    }
  }

  verifySession()
}, [])

// Load dashboard and protection entries after authentication
useEffect(() => {
  if (!authUser) return

  const checkBackend = async () => {
    try {
      const response = await axios.get(
        `${API_BASE}/api/health`,
        { timeout: 5000 }
      )

      setApiStatus(
        response.data.status === 'healthy'
          ? 'Connected'
          : 'Unavailable'
      )

      await fetchDashboard()
      await fetchProtectionEntries()

    } catch (error) {
      setApiStatus('Disconnected')
      setDashboardLoading(false)
    }
  }

  checkBackend()

  const interval = setInterval(() => {
    fetchDashboard()
    fetchProtectionEntries()
  }, 30000)

  return () => clearInterval(interval)

}, [authUser])

  // Send URL to the actual Random Forest model
  
const handleScan = async (e) => {
  e.preventDefault()

  if (!url.trim()) {
    setMessage('Please enter a URL to continue.')
    setResult(null)
    return
  }

  setScanning(true)
  setMessage('')
  setResult(null)
  setScanError(false)


  try {
    const response = await axios.post(
      `${API_BASE}/api/scan`,
      { url: url.trim() },
      {
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${sessionStorage.getItem('phishguard_token')}`,
        },
        timeout: 30000,
      }
    )

    const scanResult = response.data

    setResult(scanResult)
    setApiStatus('Connected')

    await fetchDashboard()

    setMessage('AI analysis completed successfully.')
    setScanError(false)

  } catch (error) {
    console.error('PhishGuard scan error:', error)

    setResult(null)
    setScanError(true)

    if (error.response?.status === 500) {
      setMessage(
        'Analysis could not be completed. No prediction was generated. Please try again.'
      )
    } else if (error.response?.status === 401) {
      setMessage(
        'Your login session has expired. Please log in again.'
      )
    } else if (error.code === 'ECONNABORTED') {
      setMessage(
        'Analysis timed out. Please try again.'
      )
    } else {
      setMessage(
        'Unable to complete the analysis. Please check your connection and try again.'
      )
    }

  } finally {
    setScanning(false)
  }
}

const totalScans = dashboard.total_scans
const phishingCount = dashboard.phishing_scans
const legitimateCount = dashboard.legitimate_scans

// Show loading screen while checking the login session
if (authLoading) {
  return (
    <div className="auth-page">
      <p style={{ color: '#16e6a1' }}>
        Verifying secure session...
      </p>
    </div>
  )
}

// Show login/register page if the user is not logged in
if (!authUser) {
  return <Auth onAuthenticated={handleAuthenticated} />
}

// Main dashboard
return (
  <div className="app-shell">

      {/* SIDEBAR */}
      <aside className={`sidebar ${menuOpen ? 'sidebar-open' : ''}`}>
        <div className="brand">
          <div className="brand-icon">
            <ShieldCheck size={25} />
          </div>

          <div>
            <h2>PHISH<span>GUARD</span></h2>
            <small>THREAT INTELLIGENCE</small>
          </div>

          <button
            className="close-menu"
            onClick={() => setMenuOpen(false)}
          >
            <X />
          </button>
        </div>

        <div className="side-label">WORKSPACE</div>

        <nav className="side-nav">
          <a className="nav-link active" href="#overview">
            <Activity size={18} /> Overview
          </a>

          <a className="nav-link" href="#scanner">
            <ScanSearch size={18} /> URL Scanner
          </a>

          <a className="nav-link" href="#activity">
            <Clock3 size={18} /> Scan History
          </a>
        </nav>

        <div className="side-label tools-label">SECURITY TOOLS</div>

        <nav className="side-nav">
          <a className="nav-link" href="#analytics">
            <Radar size={18} /> Threat Analytics
          </a>

          <a className="nav-link" href="#protection">
            <LockKeyhole size={18} /> Protection
          </a>
        </nav>

        <div className="sidebar-bottom">
          <div className="system-card">
            <div className="system-heading">
              <span className="live-dot" /> SYSTEM STATUS
            </div>

            <strong>{apiStatus}</strong>

            <p>
              {apiStatus === 'Connected'
                ? 'FastAPI backend is responding'
                : 'Waiting for backend connection'}
            </p>
          </div>

          <div className="profile">
  <div className="avatar">
    {authUser.full_name?.charAt(0).toUpperCase() || 'U'}
  </div>

  <div className="profile-info">
    <strong>{authUser.full_name}</strong>
    <small>{authUser.role}</small>
  </div>

  <button
    className="logout-button"
    onClick={handleLogout}
    title="Logout"
  >
    <LogOut size={17} />
  </button>
</div>
        </div>
      </aside>

      {/* MAIN CONTENT */}
      <main className="main-content" id="overview">

        <header className="topbar">
          <button
            className="mobile-menu"
            onClick={() => setMenuOpen(!menuOpen)}
          >
            {menuOpen ? <X /> : <Menu />}
          </button>

          <div className="breadcrumb">
            Workspace <ChevronRight size={15} />
            <span>Overview</span>
          </div>

          <div className="topbar-right">
            <span className="environment">
              <span className="live-dot" /> LOCAL ENVIRONMENT
            </span>
            <div className="top-avatar">PG</div>
          </div>
        </header>

        {/* HERO */}
        <section className="welcome-section">
          <div>
            <div className="eyebrow">
              <Zap size={14} /> CYBERSECURITY INTELLIGENCE PLATFORM
            </div>

            <h1>
              Stay ahead of <span>cyber threats.</span>
            </h1>

            <p>
              Monitor suspicious URLs and explore your security
              activity from one intelligent workspace.
            </p>
          </div>

          <div className="hero-symbol">
            <div className="orbit orbit-one" />
            <div className="orbit orbit-two" />
            <div className="shield-glow">
              <ShieldCheck size={55} />
            </div>
          </div>
        </section>

        {/* LIVE SESSION STATS */}
        <section className="stats-grid">

          <div className="stat-card">
            <div className="stat-top">
              <span>Session scans</span>
              <div className="stat-icon blue"><Globe /></div>
            </div>
            <h2>{totalScans}</h2>
            <p><span>Scans in this browser session</span></p>
          </div>

          <div className="stat-card">
            <div className="stat-top">
              <span>Threats detected</span>
              <div className="stat-icon purple"><ShieldAlert /></div>
            </div>
            <h2>{phishingCount}</h2>
            <p><span>Model classifications</span></p>
          </div>

          <div className="stat-card">
            <div className="stat-top">
              <span>Legitimate results</span>
              <div className="stat-icon green"><ShieldCheck /></div>
            </div>
            <h2>{legitimateCount}</h2>
            <p><span>Model classifications</span></p>
          </div>

          <div className="stat-card">
            <div className="stat-top">
              <span>System status</span>
              <div className="stat-icon orange"><Activity /></div>
            </div>
            <h2 className="status-text">{apiStatus}</h2>
            <p>
              <span className="status-wait">●</span> FastAPI connection
            </p>
          </div>

        </section>

        {/* SCANNER AND CHART */}
        <section className="content-grid">

          <div className="panel scanner-panel" id="scanner">

            <div className="panel-heading">
              <div>
                <div className="panel-kicker">THREAT ANALYSIS</div>
                <h3>URL Security Scanner</h3>
              </div>

              <div className="scanner-icon">
                <Radar size={22} />
              </div>
            </div>

            <p className="panel-description">
              Enter a website address to analyze it using
              your trained Random Forest model.
            </p>

            <form onSubmit={handleScan}>
              <label htmlFor="url-input">TARGET URL</label>

              <div className="url-input-wrap">
                <Globe size={19} />

                <input
                  id="url-input"
                  type="text"
                  placeholder="https://example.com"
                  value={url}
                  onChange={(e) => setUrl(e.target.value)}
                  disabled={scanning}
                />

                <button type="submit" disabled={scanning}>
                  {scanning ? 'Scanning...' : 'Scan URL'}
                  <ArrowUpRight size={17} />
                </button>
              </div>
            </form>

            
{scanning && (
  <motion.div
    className="ai-analysis-box"
    initial={{ opacity: 0, y: 10 }}
    animate={{ opacity: 1, y: 0 }}
  >
    <div className="ai-analysis-heading">
      <div className="ai-pulse-icon">
        <Radar size={21} />
      </div>

      <div>
        <strong>AI Threat Analysis in Progress</strong>
        <p>Random Forest model is analyzing your URL...</p>
      </div>
    </div>

    <div className="analysis-progress-track">
      <div className="analysis-progress-bar" />
    </div>

    <div className="analysis-steps">
      <span>URL validation</span>
      <span>Feature analysis</span>
      <span>ML prediction</span>
    </div>
  </motion.div>
)}

{message && !scanning && (
  <div className={`scan-message ${scanError ? 'scan-error' : 'scan-success'}`}>
    {scanError
      ? <ShieldAlert size={17} />
      : <CircleCheck size={17} />
    }

    <span>{message}</span>
  </div>
)}

            
{/* SCAN RESULT */}
{result && (
  <motion.div
    className={`result-card ${
      result.classification_source === 'user_list'
        ? result.list_match === 'blocklist'
          ? 'danger-result'
          : 'safe-result'
        : result.prediction === 1
          ? 'danger-result'
          : 'safe-result'
    }`}
    initial={{ opacity: 0, y: 15 }}
    animate={{ opacity: 1, y: 0 }}
  >
    <div className="result-heading">
      {result.classification_source === 'user_list' ? (
        result.list_match === 'blocklist'
          ? <ShieldAlert size={25} />
          : <ShieldCheck size={25} />
      ) : (
        result.prediction === 1
          ? <ShieldAlert size={25} />
          : <ShieldCheck size={25} />
      )}

      <div>
        <h3>
          {result.classification_source === 'user_list'
            ? result.list_match === 'blocklist'
              ? 'User-Flagged Website'
              : 'User-Trusted Website'
            : result.prediction === 1
              ? 'Potential Phishing Detected'
              : 'Classified as Legitimate'}
        </h3>

        <p>{result.url}</p>
      </div>
    </div>

    {result.classification_source === 'user_list' ? (
      <>
        <div className="result-meta">
          <span>Detection source</span>
          <strong>Protection Center</strong>

          <span>List category</span>
          <strong>
            {result.list_match === 'blocklist'
              ? 'Flagged Websites'
              : 'Trusted Websites'}
          </strong>
        </div>

        <p className="chart-footnote">
          Matched saved website: {result.matched_url}
        </p>
      </>
    ) : (
      <>
        <div className="probability-section">
          <div className="probability-label">
            <span>Model phishing probability</span>
            <strong>{result.phishing_probability}%</strong>
          </div>

          <div className="probability-track">
            <div
              className="probability-fill"
              style={{
                width: `${result.phishing_probability}%`,
              }}
            />
          </div>
        </div>

        <div className="result-meta">
          <span>Algorithm</span>
          <strong>{result.model}</strong>

          <span>Features</span>
          <strong>{result.features_used}/30</strong>
        </div>

{result.has_suspicious_indicators && (
  <div className="result-warning">
    <ShieldAlert size={16} />
    <div>
      <strong>Suspicious URL Patterns Detected</strong>

      <ul>
        {result.suspicious_indicators.map((indicator, index) => (
          <li key={index}>{indicator}</li>
        ))}
      </ul>

      <small>
        These patterns may indicate risk, but do not confirm
        that the website is malicious.
      </small>
    </div>
  </div>
)}

        <details className="feature-details">
          <summary>View extracted feature values</summary>

          <div className="feature-list">
            {Object.entries(result.feature_values).map(
              ([name, value]) => (
                <div className="feature-item" key={name}>
                  <span>{name}</span>
                  <strong>{value}</strong>
                </div>
              )
            )}
          </div>
        </details>
      </>
    )}
  </motion.div>
)}

            <div className="scanner-note">
              <LockKeyhole size={15} />
              <span>
                The scanner sends the URL string to your local API.
                It does not open the target website.
              </span>
            </div>

          </div>

          {/* CHART */}
          <div className="panel chart-panel" id="scan-chart">

            <div className="panel-heading">
              <div>
                <div className="panel-kicker">ACTIVITY OVERVIEW</div>
                <h3>Scanning activity</h3>
              </div>

              <span className="chart-period">Last 7 days</span>
            </div>

            <div className="chart-area">
  <ResponsiveContainer width="100%" height="100%">
    <AreaChart
      data={dashboard.daily_activity.map((item) => ({
        day: new Date(
          `${item.scan_date}T00:00:00`
        ).toLocaleDateString('en-IN', {
          day: '2-digit',
          month: 'short',
        }),
        scans: item.total_scans,
      }))}
    >
      <defs>
        <linearGradient
          id="scanGradient"
          x1="0"
          y1="0"
          x2="0"
          y2="1"
        >
          <stop
            offset="0%"
            stopColor="#16e6a1"
            stopOpacity={0.3}
          />
          <stop
            offset="100%"
            stopColor="#16e6a1"
            stopOpacity={0}
          />
        </linearGradient>
      </defs>

      <XAxis
        dataKey="day"
        axisLine={false}
        tickLine={false}
        tick={{ fill: '#7e8b9d', fontSize: 11 }}
      />

      <Tooltip
        contentStyle={{
          background: '#111d2b',
          border: '1px solid #26384a',
          borderRadius: '10px',
        }}
      />

      <Area
        type="monotone"
        dataKey="scans"
        stroke="#16e6a1"
        strokeWidth={2.5}
        fill="url(#scanGradient)"
      />
    </AreaChart>
  </ResponsiveContainer>
</div>

           <p className="chart-footnote">
            Live scan activity retrieved from your MySQL database.
          </p>
          </div>

        </section>

        {/* SCAN HISTORY */}
        <section className="panel activity-panel" id="activity">

          <div className="panel-heading">
            <div>
              <div className="panel-kicker">RECENT OPERATIONS</div>
              <h3>Recent scan activity</h3>
            </div>

            <span className="chart-period">
              {totalScans} scans stored
            </span>
          </div>

          <div className="activity-table">

            <div className="table-head">
              <span>WEBSITE / DOMAIN</span>
              <span>TIME</span>
              <span>STATUS</span>
            </div>

            {dashboardLoading ? (
  <div className="empty-history">
    <Activity size={28} />
    <p>Loading scan history...</p>
  </div>
) : dashboard.recent_scans.length === 0 ? (
  <div className="empty-history">
    <ScanSearch size={28} />
    <p>No scans found in your database yet.</p>
  </div>
) : (
  dashboard.recent_scans.map((item) => (
    <div className="table-row" key={item.scan_id}>
      <div className="domain-cell">
        <div className="domain-icon">
          <Globe size={16} />
        </div>
        {item.url}
      </div>

      <span className="time-cell">
        {new Date(item.scanned_at).toLocaleString('en-IN')}
      </span>

      <span className={`activity-status ${
        item.result === 'Phishing'
         ? 'danger'
         : item.has_suspicious_indicators
         ? 'danger'
         : 'trusted'
    }`}>
  {item.result === 'Phishing' || item.has_suspicious_indicators
    ? <ShieldAlert size={14} />
    : <CircleCheck size={14} />}
  {item.display_result || item.result}
</span>
    </div>
  ))
)}

</div>

<p className="chart-footnote">
  Showing the latest 10 scans from your MySQL database.
</p>

</section>
{/* THREAT ANALYTICS PAGE */}
<section className="advanced-section" id="analytics">

  <div className="advanced-heading">
    <div>
      <div className="panel-kicker">SECURITY INTELLIGENCE</div>
      <h2>Threat Analytics</h2>
      <p>Understand the phishing activity detected by PhishGuard.</p>
    </div>

    <div className="advanced-icon">
      <Radar size={28} />
    </div>
  </div>

  <div className="advanced-stats">

    <div className="advanced-card">
      <span>Total URLs scanned</span>
      <h2>{totalScans}</h2>
      <small>Recorded scan results</small>
    </div>

    <div className="advanced-card">
      <span>Phishing detections</span>
      <h2 className="danger-text">{phishingCount}</h2>
      <small>Classified as phishing</small>
    </div>

    <div className="advanced-card">
      <span>Legitimate URLs</span>
      <h2 className="safe-text">{legitimateCount}</h2>
      <small>Classified as legitimate</small>
    </div>

    <div className="advanced-card">
      <span>Phishing share</span>
      <h2>
        {totalScans
          ? ((phishingCount / totalScans) * 100).toFixed(1)
          : '0.0'}%
      </h2>
      <small>Percentage of recorded scans</small>
    </div>

  </div>

  <div className="panel advanced-chart">

    <div className="panel-heading">
      <div>
        <div className="panel-kicker">SEVEN-DAY REPORT</div>
        <h3>Daily scanning activity</h3>
      </div>
      <Activity size={22} />
    </div>

    {dashboard.daily_activity.length === 0 ? (
      <p className="advanced-empty">No daily activity available yet.</p>
    ) : (
      dashboard.daily_activity.map((item) => {
        const maxScans = Math.max(
          1,
          ...dashboard.daily_activity.map((day) => day.total_scans)
        )

        return (
          <div className="daily-row" key={item.scan_date}>

            <span>
              {new Date(
                `${item.scan_date}T00:00:00`
              ).toLocaleDateString('en-IN', {
                day: '2-digit',
                month: 'short',
              })}
            </span>

            <div className="daily-track">
              <div
                className="daily-fill"
                style={{
                  width: `${(item.total_scans / maxScans) * 100}%`,
                }}
              />
            </div>

            <strong>{item.total_scans}</strong>

          </div>
        )
      })
    )}

  </div>

  <p className="analytics-disclaimer">
    These statistics represent the classifications stored by the
    current PhishGuard model. They are not verified global threat
    intelligence or live internet-wide detection statistics.
  </p>

</section>


{/* PROTECTION CENTER */}
<section className="advanced-section" id="protection">

  <div className="advanced-heading">
    <div>
      <div className="panel-kicker">BROWSING SECURITY</div>
      <h2>Protection Center</h2>
      <p>Manage websites you trust and URLs you want to flag.</p>
    </div>

    <div className="advanced-icon">
      <ShieldCheck size={28} />
    </div>
  </div>

  <div className="protection-grid">

    {/* TRUSTED WEBSITES */}
    <div className="panel protection-card">

      <div className="panel-heading">
        <div>
          <div className="panel-kicker">TRUST MANAGEMENT</div>
          <h3>Trusted Websites</h3>
        </div>

        <ShieldCheck color="#16e6a1" size={25} />
      </div>

      <form onSubmit={addTrustedUrl} className="protection-form">

        <input
          type="text"
          placeholder="Enter trusted website URL"
          value={trustedUrl}
          onChange={(e) => setTrustedUrl(e.target.value)}
          required
        />

        <button type="submit">
          Add Trusted
        </button>

      </form>

      <div className="protection-list">

        {trustedUrls.length === 0 ? (
          <p className="advanced-empty">
            No trusted websites added.
          </p>
        ) : (
          trustedUrls.map((item) => (
            <div
              className="protection-item"
              key={item.entry_id}
            >
              <span>
                <CircleCheck size={16} />
                {item.url}
              </span>

              <button
                type="button"
                onClick={() => removeProtectionEntry(item.entry_id)}
              >
                Remove
              </button>
            </div>
          ))
        )}

      </div>

    </div>

    {/* FLAGGED WEBSITES */}
    <div className="panel protection-card">

      <div className="panel-heading">
        <div>
          <div className="panel-kicker">THREAT MANAGEMENT</div>
          <h3>Flagged Websites</h3>
        </div>

        <ShieldAlert color="#ff7272" size={25} />
      </div>

      <form onSubmit={addBlockedUrl} className="protection-form">

        <input
          type="text"
          placeholder="Enter suspicious website URL"
          value={blockedUrl}
          onChange={(e) => setBlockedUrl(e.target.value)}
          required
        />

        <button type="submit" className="block-button">
          Flag URL
        </button>

      </form>

      <div className="protection-list">

        {blockedUrls.length === 0 ? (
          <p className="advanced-empty">
            No flagged websites added.
          </p>
        ) : (
          blockedUrls.map((item) => (
            <div
              className="protection-item"
              key={item.entry_id}
            >
              <span>
                <ShieldAlert size={16} />
                {item.url}
              </span>

              <button
                type="button"
                onClick={() => removeProtectionEntry(item.entry_id)}
              >
                Remove
              </button>
            </div>
          ))
        )}

      </div>

    </div>

  </div>

</section>

        {/* FOOTER */}
        <footer className="footer">
          <span>
            <Terminal size={14} /> PHISHGUARD
            <span className="footer-muted"> / SECURITY WORKSPACE</span>
          </span>

          <span>
            Built for safer browsing
            <span className="footer-heart">◆</span>
          </span>
        </footer>

      </main>
    </div>
  )
}

export default App
