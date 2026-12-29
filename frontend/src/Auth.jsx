import { useState } from 'react'
import axios from 'axios'
import { motion } from 'framer-motion'
import {
  ShieldCheck,
  Mail,
  LockKeyhole,
  User,
  ArrowRight,
  UserPlus,
  LogIn,
} from 'lucide-react'

const API_BASE = 'https://phishguard-production-74b7f143.up.railway.app'

function Auth({ onAuthenticated }) {
  const [isRegister, setIsRegister] = useState(false)
  const [fullName, setFullName] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')

  const handleSubmit = async (e) => {
    e.preventDefault()

    setLoading(true)
    setError('')
    setSuccess('')

    try {
      if (isRegister) {
        await axios.post(`${API_BASE}/api/auth/register`, {
          full_name: fullName.trim(),
          email: email.trim(),
          password,
        })

        setSuccess('Account created! Signing you in...')

        // Automatically log in after registration
        const loginResponse = await axios.post(
          `${API_BASE}/api/auth/login`,
          {
            email: email.trim(),
            password,
          }
        )

        onAuthenticated(loginResponse.data)
      } else {
        const response = await axios.post(
          `${API_BASE}/api/auth/login`,
          {
            email: email.trim(),
            password,
          }
        )

        onAuthenticated(response.data)
      }
    } catch (err) {
      setError(
        err.response?.data?.detail ||
        'Something went wrong. Please try again.'
      )
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="auth-page">
      <motion.div
        className="auth-card"
        initial={{ opacity: 0, y: 25 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.5 }}
      >
        <div className="auth-brand-icon">
          <ShieldCheck size={34} />
        </div>

        <div className="auth-brand">
          PHISH<span>GUARD</span>
        </div>

        <p className="auth-subtitle">
          THREAT INTELLIGENCE PLATFORM
        </p>

        <div className="auth-heading">
          <h1>
            {isRegister ? 'Create your account' : 'Welcome back'}
          </h1>

          <p>
            {isRegister
              ? 'Join PhishGuard and secure your browsing.'
              : 'Sign in to access your security workspace.'}
          </p>
        </div>

        <form className="auth-form" onSubmit={handleSubmit}>

          {isRegister && (
            <div className="auth-field">
              <label>FULL NAME</label>
              <div className="auth-input-wrap">
                <User size={18} />
                <input
                  type="text"
                  placeholder="Enter your full name"
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  minLength={2}
                  maxLength={100}
                  required
                />
              </div>
            </div>
          )}

          <div className="auth-field">
            <label>EMAIL ADDRESS</label>
            <div className="auth-input-wrap">
              <Mail size={18} />
              <input
                type="email"
                placeholder="Enter your email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                required
              />
            </div>
          </div>

          <div className="auth-field">
            <label>PASSWORD</label>
            <div className="auth-input-wrap">
              <LockKeyhole size={18} />
              <input
                type="password"
                placeholder="Enter your password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                minLength={8}
                maxLength={128}
                required
              />
            </div>
          </div>

          {error && (
            <div className="auth-error">
              {error}
            </div>
          )}

          {success && (
            <div className="auth-success">
              {success}
            </div>
          )}

          <button
            className="auth-submit"
            type="submit"
            disabled={loading}
          >
            {loading
              ? 'Please wait...'
              : isRegister
                ? 'Create Account'
                : 'Sign In'}

            {!loading && <ArrowRight size={18} />}
          </button>

        </form>

        <div className="auth-switch">
          {isRegister
            ? 'Already have an account?'
            : "Don't have an account?"}

          <button
            type="button"
            onClick={() => {
              setIsRegister(!isRegister)
              setError('')
              setSuccess('')
            }}
          >
            {isRegister ? 'Sign In' : 'Register'}
          </button>
        </div>

        <div className="auth-security">
          <LockKeyhole size={14} />
          SECURE AUTHENTICATION
        </div>

      </motion.div>
    </div>
  )
}

export default Auth
