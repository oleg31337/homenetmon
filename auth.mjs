import crypto from 'crypto';
import appOptions from './appoptions.mjs';
import appLogger from './applogger.mjs';

const options = new appOptions();
const logger = new appLogger();

const COOKIE = 'hnm_auth';
const MAX_AGE = 7 * 24 * 3600 * 1000; // 7 days

/**
 * Optional single-user authentication.
 *
 * Off by default (a home dashboard on a trusted LAN). Enable it by setting
 * ADMIN_PASSWORD_HASH (preferred, scrypt, see scripts/hash-password.mjs) or
 * ADMIN_PASSWORD in the environment / .env file.
 *
 * Uses node:crypto only, so the container needs no extra native module.
 */
class appAuth {
    #attempts = new Map(); // ip -> { count, since }

    get enabled() {
        return Boolean(options.get('ADMIN_PASSWORD_HASH') || options.get('ADMIN_PASSWORD'));
    }

    static #b64(buf) {
        return Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    }

    static #unb64(str) {
        return Buffer.from(String(str).replace(/-/g, '+').replace(/_/g, '/'), 'base64');
    }

    // scrypt$N$r$p$saltB64$hashB64
    static hashPassword(password, { N = 16384, r = 8, p = 1 } = {}) {
        const salt = crypto.randomBytes(16);
        const hash = crypto.scryptSync(String(password), salt, 32, { N, r, p, maxmem: 128 * N * r * 2 });
        return ['scrypt', N, r, p, salt.toString('base64'), hash.toString('base64')].join('$');
    }

    #verifyPassword(password) {
        const plain = options.get('ADMIN_PASSWORD');
        const stored = options.get('ADMIN_PASSWORD_HASH');
        if (stored) {
            if (stored.startsWith('$argon2')) {
                logger.error('appAuth: ADMIN_PASSWORD_HASH is an argon2 hash, which this build cannot verify. ' +
                    'Generate a scrypt hash with: node scripts/hash-password.mjs');
                return false;
            }
            const parts = String(stored).split('$');
            if (parts.length !== 6 || parts[0] !== 'scrypt') {
                logger.error('appAuth: ADMIN_PASSWORD_HASH is not in the scrypt$N$r$p$salt$hash format');
                return false;
            }
            const [, N, r, p, saltB64, hashB64] = parts;
            try {
                const salt = Buffer.from(saltB64, 'base64');
                const expected = Buffer.from(hashB64, 'base64');
                const actual = crypto.scryptSync(String(password), salt, expected.length,
                    { N: parseInt(N, 10), r: parseInt(r, 10), p: parseInt(p, 10), maxmem: 128 * parseInt(N, 10) * parseInt(r, 10) * 2 });
                return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
            } catch (error) {
                logger.error('appAuth: password hash verification failed', error.message || error);
                return false;
            }
        }
        if (plain) {
            const a = crypto.createHash('sha256').update(String(password)).digest();
            const b = crypto.createHash('sha256').update(String(plain)).digest();
            return crypto.timingSafeEqual(a, b);
        }
        return false;
    }

    #sign(payload) {
        const secret = options.sessionSecret();
        return crypto.createHmac('sha256', String(secret)).update(payload).digest('base64')
            .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    }

    issueToken() {
        const payload = appAuth.#b64(JSON.stringify({ v: 1, iat: Date.now(), exp: Date.now() + MAX_AGE }));
        return payload + '.' + this.#sign(payload);
    }

    verifyToken(token) {
        try {
            if (typeof token !== 'string' || !token.includes('.')) return false;
            const [payload, sig] = token.split('.');
            const expected = this.#sign(payload);
            const a = Buffer.from(sig);
            const b = Buffer.from(expected);
            if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return false;
            const data = JSON.parse(appAuth.#unb64(payload).toString('utf8'));
            return data && data.v === 1 && data.exp > Date.now();
        } catch {
            return false;
        }
    }

    #tokenFromRequest(req) {
        const header = req.headers.cookie || '';
        for (const part of header.split(';')) {
            const [name, ...rest] = part.trim().split('=');
            if (name === COOKIE) return decodeURIComponent(rest.join('='));
        }
        return '';
    }

    isAuthenticated(req) {
        if (!this.enabled) return true;
        return this.verifyToken(this.#tokenFromRequest(req));
    }

    cookieHeader(token, secure) {
        const attrs = [`${COOKIE}=${encodeURIComponent(token)}`, 'Path=/', 'HttpOnly', 'SameSite=Lax', `Max-Age=${Math.floor(MAX_AGE / 1000)}`];
        if (secure) attrs.push('Secure');
        return attrs.join('; ');
    }

    clearCookieHeader(secure) {
        const attrs = [`${COOKIE}=`, 'Path=/', 'HttpOnly', 'SameSite=Lax', 'Max-Age=0'];
        if (secure) attrs.push('Secure');
        return attrs.join('; ');
    }

    #rateLimited(ip) {
        const now = Date.now();
        const entry = this.#attempts.get(ip);
        if (!entry || now - entry.since > 5 * 60 * 1000) {
            this.#attempts.set(ip, { count: 1, since: now });
            return false;
        }
        entry.count += 1;
        if (entry.count > 8) return true;
        return false;
    }

    // Express endpoint handlers -------------------------------------------------
    status(req, res) {
        return res.json({ required: this.enabled, authenticated: this.isAuthenticated(req) });
    }

    login(req, res) {
        if (!this.enabled) return res.json({ msg: ['Not required', 'Authentication is disabled'] });
        const ip = req.ip || (req.socket && req.socket.remoteAddress) || 'unknown';
        if (this.#rateLimited(ip)) {
            logger.log(`appAuth: too many login attempts from ${ip}`);
            return res.status(429).json({ err: ['Error', 'Too many attempts, try again in a few minutes'] });
        }
        const password = typeof req.body.password === 'string' ? req.body.password : '';
        if (!password) return res.status(400).json({ err: ['Error', 'Password is required'] });
        if (!this.#verifyPassword(password)) {
            logger.log(`appAuth: failed login from ${ip}`);
            return res.status(401).json({ err: ['Error', 'Wrong password'] });
        }
        this.#attempts.delete(ip);
        logger.log(`appAuth: successful login from ${ip}`);
        res.setHeader('Set-Cookie', this.cookieHeader(this.issueToken(), req.secure));
        return res.json({ msg: ['Welcome', 'You are logged in'] });
    }

    logout(req, res) {
        res.setHeader('Set-Cookie', this.clearCookieHeader(req.secure));
        if (req.is && req.is('application/json')) return res.json({ msg: ['Logged out', ''] });
        return res.redirect('/');
    }

    middleware() {
        const PUBLIC = ['/api/healthcheck', '/api/auth', '/api/login'];
        return (req, res, next) => {
            if (!this.enabled) return next();
            // req.path is relative to the mount point (/api), so rebuild the full path
            const full = (req.baseUrl || '') + req.path;
            if (PUBLIC.includes(full) || PUBLIC.includes(req.path)) return next();
            if (this.isAuthenticated(req)) return next();
            return res.status(401).json({ err: ['Unauthorized', 'Please sign in'] });
        };
    }
}

export default appAuth;
