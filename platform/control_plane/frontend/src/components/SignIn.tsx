import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Card, CardContent } from '@/components/ui/card';
import { BRAND } from '../brand';
import BrandMark from './BrandMark';
import ThemeSelector from './ThemeSelector';
import { useState } from 'react';
import { useAuth } from '../auth/AuthContext';

type View = 'signIn' | 'newPassword' | 'forgotPassword' | 'confirmReset' | 'signUp' | 'confirmSignUp';

// Mirrors the pool's password_policy in modules/cognito/main.tf (min 12,
// upper/lower/number/symbol). Shown inline on the sign-up form so users
// don't submit and bounce off Cognito's raw error.
const PASSWORD_POLICY_HINT = 'At least 12 characters, with upper, lower, number, and symbol.';

export default function SignIn() {
  const {
    signIn,
    completeNewPassword,
    forgotPassword,
    confirmForgotPassword,
    signUp,
    confirmSignUp,
    resendConfirmationCode,
  } = useAuth();
  const [view, setView] = useState<View>('signIn');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [name, setName] = useState('');
  const [newPwd, setNewPwd] = useState('');
  const [code, setCode] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const [message, setMessage] = useState('');

  const handleSignIn = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setMessage('');

    // Disabled demo account. Blocked client-side so the user gets an
    // immediate, specific message rather than Cognito's generic
    // 'NotAuthorizedException'. If the account is ever re-enabled,
    // remove this guard rather than working around it here.
    if (email.trim().toLowerCase() === 'demo@example.com') {
      setError('This email has been disabled. Please create an account with your work email id.');
      return;
    }

    setLoading(true);
    try {
      const result = await signIn(email, password);
      if (result.needsNewPassword) setView('newPassword');
    } catch (err: any) {
      setError(err.message || 'Sign in failed');
    } finally {
      setLoading(false);
    }
  };

  const handleNewPassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      await completeNewPassword(newPwd);
    } catch (err: any) {
      setError(err.message || 'Failed to set new password');
    } finally {
      setLoading(false);
    }
  };

  const handleForgotPassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      await forgotPassword(email);
      setMessage('Verification code sent to your email.');
      setView('confirmReset');
    } catch (err: any) {
      setError(err.message || 'Failed to send reset code');
    } finally {
      setLoading(false);
    }
  };

  const handleConfirmReset = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      await confirmForgotPassword(email, code, newPwd);
      setMessage('Password reset successful. Please sign in.');
      setView('signIn');
      setPassword('');
      setNewPwd('');
      setCode('');
    } catch (err: any) {
      setError(err.message || 'Failed to reset password');
    } finally {
      setLoading(false);
    }
  };

  const handleSignUp = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setMessage('');
    setLoading(true);
    try {
      await signUp(email, password, name || undefined);
      setMessage('We sent a verification code to your email.');
      setView('confirmSignUp');
    } catch (err: any) {
      // Cognito surfaces the PreSignUp Lambda's rejection text under
      // err.message — that copy is already user-facing.
      setError(err.message || 'Sign up failed');
    } finally {
      setLoading(false);
    }
  };

  const handleConfirmSignUp = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      await confirmSignUp(email, code);
      setMessage('Account confirmed. Please sign in.');
      setView('signIn');
      setPassword('');
      setCode('');
    } catch (err: any) {
      setError(err.message || 'Failed to confirm sign up');
    } finally {
      setLoading(false);
    }
  };

  const handleResendCode = async () => {
    setError('');
    setMessage('');
    setLoading(true);
    try {
      await resendConfirmationCode(email);
      setMessage('A new code was sent to your email.');
    } catch (err: any) {
      setError(err.message || 'Failed to resend code');
    } finally {
      setLoading(false);
    }
  };

  const inputClass = "h-11 w-full px-4 py-2 border border-slate-200 rounded-lg text-sm focus:outline-none focus:ring-2 focus:ring-ring/20 focus:border-ring transition-all bg-white";
  const btnClass = "h-11 w-full py-2 px-4 bg-blue-600 text-white text-sm font-semibold rounded-lg hover:bg-blue-700 disabled:opacity-50 transition-all shadow-sm hover:shadow-md disabled:cursor-not-allowed";

  return (
    <div className="min-h-dvh bg-background flex items-center justify-center relative px-4 py-10 overflow-hidden">
      <div className="absolute right-4 top-4 z-10"><ThemeSelector /></div>
      <Card className="w-full max-w-md border-border shadow-sm relative z-10 py-8"><CardContent className="px-8">
        <div className="text-center mb-8">
          <div className="flex justify-center mb-4"><BrandMark className="w-52 h-auto" /></div>
          <p className="text-sm font-semibold text-blue-700 mb-2">{BRAND.company} · {BRAND.edition}</p>
          <h1 className="text-2xl font-bold text-slate-900 mb-2">Welcome Back</h1>
          <p className="text-sm text-slate-500">Sign in to {BRAND.productName}</p>
        </div>

        {error && (
          <div className="mb-6 p-4 bg-red-50 border border-red-200 rounded-xl text-sm text-red-700 flex items-start gap-3">
            <svg className="w-5 h-5 flex-shrink-0 mt-0.5" fill="currentColor" viewBox="0 0 20 20">
              <path fillRule="evenodd" d="M10 18a8 8 0 100-16 8 8 0 000 16zM8.707 7.293a1 1 0 00-1.414 1.414L8.586 10l-1.293 1.293a1 1 0 101.414 1.414L10 11.414l1.293 1.293a1 1 0 001.414-1.414L11.414 10l1.293-1.293a1 1 0 00-1.414-1.414L10 8.586 8.707 7.293z" clipRule="evenodd" />
            </svg>
            <span>{error}</span>
          </div>
        )}
        {message && (
          <div className="mb-6 p-4 bg-green-50 border border-green-200 rounded-xl text-sm text-green-700 flex items-start gap-3">
            <svg className="w-5 h-5 flex-shrink-0 mt-0.5" fill="currentColor" viewBox="0 0 20 20">
              <path fillRule="evenodd" d="M10 18a8 8 0 100-16 8 8 0 000 16zm3.707-9.293a1 1 0 00-1.414-1.414L9 10.586 7.707 9.293a1 1 0 00-1.414 1.414l2 2a1 1 0 001.414 0l4-4z" clipRule="evenodd" />
            </svg>
            <span>{message}</span>
          </div>
        )}

        {view === 'signIn' && (
          <form onSubmit={handleSignIn} className="space-y-5">
            <div>
              <label className="block text-sm font-semibold text-slate-700 mb-2">Email</label>
              <Input
                type="email"
                value={email}
                onChange={e => setEmail(e.target.value)}
                className={inputClass}
                placeholder="you@example.com"
                required
              />
            </div>
            <div>
              <label className="block text-sm font-semibold text-slate-700 mb-2">Password</label>
              <Input
                type="password"
                value={password}
                onChange={e => setPassword(e.target.value)}
                className={inputClass}
                placeholder="Enter your password"
                required
              />
            </div>
            <Button type="submit" disabled={loading} className={btnClass}>
              {loading ? 'Signing in...' : 'Sign In'}
            </Button>
            <Button variant="link" type="button" onClick={() => { setError(''); setMessage(''); setView('forgotPassword'); }} className="w-full text-sm text-blue-600 hover:text-blue-700 font-medium transition-colors mt-3">
              Forgot password?
            </Button>
            <div className="pt-4 mt-2 border-t border-slate-100 text-center">
              <span className="text-sm text-slate-500">Don't have an account? </span>
              <Button variant="link"
                type="button"
                onClick={() => { setError(''); setMessage(''); setPassword(''); setView('signUp'); }}
                className="text-sm text-blue-600 hover:text-blue-700 font-semibold transition-colors"
              >
                Create account
              </Button>
            </div>
          </form>
        )}

        {view === 'newPassword' && (
          <form onSubmit={handleNewPassword} className="space-y-5">
            <p className="text-sm text-slate-600 bg-blue-50 p-4 rounded-xl border border-blue-100">You must set a new password to continue.</p>
            <div>
              <label className="block text-sm font-semibold text-slate-700 mb-2">New Password</label>
              <Input
                type="password"
                value={newPwd}
                onChange={e => setNewPwd(e.target.value)}
                className={inputClass}
                placeholder="Enter new password"
                required
              />
            </div>
            <Button type="submit" disabled={loading} className={btnClass}>
              {loading ? 'Setting password...' : 'Set Password'}
            </Button>
          </form>
        )}

        {view === 'forgotPassword' && (
          <form onSubmit={handleForgotPassword} className="space-y-5">
            <p className="text-sm text-slate-600 bg-blue-50 p-4 rounded-xl border border-blue-100">Enter your email to receive a verification code.</p>
            <div>
              <label className="block text-sm font-semibold text-slate-700 mb-2">Email</label>
              <Input
                type="email"
                value={email}
                onChange={e => setEmail(e.target.value)}
                className={inputClass}
                placeholder="you@example.com"
                required
              />
            </div>
            <Button type="submit" disabled={loading} className={btnClass}>
              {loading ? 'Sending...' : 'Send Code'}
            </Button>
            <Button variant="link" type="button" onClick={() => { setError(''); setMessage(''); setView('signIn'); }} className="w-full text-sm text-blue-600 hover:text-blue-700 font-medium transition-colors mt-3">
              Back to sign in
            </Button>
          </form>
        )}

        {view === 'confirmReset' && (
          <form onSubmit={handleConfirmReset} className="space-y-5">
            <p className="text-sm text-slate-600 bg-blue-50 p-4 rounded-xl border border-blue-100">Enter the code sent to your email and your new password.</p>
            <div>
              <label className="block text-sm font-semibold text-slate-700 mb-2">Verification Code</label>
              <Input
                type="text"
                value={code}
                onChange={e => setCode(e.target.value)}
                className={inputClass}
                placeholder="Enter 6-digit code"
                required
              />
            </div>
            <div>
              <label className="block text-sm font-semibold text-slate-700 mb-2">New Password</label>
              <Input
                type="password"
                value={newPwd}
                onChange={e => setNewPwd(e.target.value)}
                className={inputClass}
                placeholder="Enter new password"
                required
              />
            </div>
            <Button type="submit" disabled={loading} className={btnClass}>
              {loading ? 'Resetting...' : 'Reset Password'}
            </Button>
            <Button variant="link" type="button" onClick={() => { setError(''); setMessage(''); setView('signIn'); }} className="w-full text-sm text-blue-600 hover:text-blue-700 font-medium transition-colors mt-3">
              Back to sign in
            </Button>
          </form>
        )}

        {view === 'signUp' && (
          <form onSubmit={handleSignUp} className="space-y-5">
            <p className="text-sm text-slate-600 bg-blue-50 p-4 rounded-xl border border-blue-100">
              Use your official company email. Public providers (Gmail, Yahoo, Hotmail, iCloud, etc.) are not accepted.
            </p>
            <div>
              <label className="block text-sm font-semibold text-slate-700 mb-2">Full Name</label>
              <Input
                type="text"
                value={name}
                onChange={e => setName(e.target.value)}
                className={inputClass}
                placeholder="Jane Doe"
                autoComplete="name"
              />
            </div>
            <div>
              <label className="block text-sm font-semibold text-slate-700 mb-2">Work Email</label>
              <Input
                type="email"
                value={email}
                onChange={e => setEmail(e.target.value)}
                className={inputClass}
                placeholder="you@yourcompany.com"
                autoComplete="email"
                required
              />
            </div>
            <div>
              <label className="block text-sm font-semibold text-slate-700 mb-2">Password</label>
              <Input
                type="password"
                value={password}
                onChange={e => setPassword(e.target.value)}
                className={inputClass}
                placeholder="Create a strong password"
                autoComplete="new-password"
                required
              />
              <p className="mt-2 text-xs text-slate-500">{PASSWORD_POLICY_HINT}</p>
            </div>
            <Button type="submit" disabled={loading} className={btnClass}>
              {loading ? 'Creating account...' : 'Create Account'}
            </Button>
            <Button variant="link" type="button" onClick={() => { setError(''); setMessage(''); setView('signIn'); }} className="w-full text-sm text-blue-600 hover:text-blue-700 font-medium transition-colors mt-3">
              Back to sign in
            </Button>
          </form>
        )}

        {view === 'confirmSignUp' && (
          <form onSubmit={handleConfirmSignUp} className="space-y-5">
            <p className="text-sm text-slate-600 bg-blue-50 p-4 rounded-xl border border-blue-100">
              Check your inbox for a 6-digit verification code and enter it below.
            </p>
            <div>
              <label className="block text-sm font-semibold text-slate-700 mb-2">Email</label>
              <Input
                type="email"
                value={email}
                onChange={e => setEmail(e.target.value)}
                className={inputClass}
                placeholder="you@yourcompany.com"
                autoComplete="email"
                required
              />
            </div>
            <div>
              <label className="block text-sm font-semibold text-slate-700 mb-2">Verification Code</label>
              <Input
                type="text"
                value={code}
                onChange={e => setCode(e.target.value)}
                className={inputClass}
                placeholder="Enter 6-digit code"
                inputMode="numeric"
                autoComplete="one-time-code"
                required
              />
            </div>
            <Button type="submit" disabled={loading} className={btnClass}>
              {loading ? 'Confirming...' : 'Confirm Account'}
            </Button>
            <Button variant="link" type="button" onClick={handleResendCode} disabled={loading || !email} className="w-full text-sm text-blue-600 hover:text-blue-700 font-medium transition-colors mt-3 disabled:opacity-50 disabled:cursor-not-allowed">
              Resend code
            </Button>
            <Button variant="link" type="button" onClick={() => { setError(''); setMessage(''); setView('signIn'); }} className="w-full text-sm text-slate-500 hover:text-slate-700 font-medium transition-colors">
              Back to sign in
            </Button>
          </form>
        )}
      </CardContent></Card>
      <p className="absolute bottom-3 text-xs text-muted-foreground">{BRAND.company} · {BRAND.edition}</p>
    </div>
  );
}
