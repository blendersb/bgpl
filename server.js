process.env.TZ = 'Asia/Kolkata';
require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const path = require('path');
const helmet = require('helmet');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const jwt = require('jsonwebtoken');
const mongoSanitize = require('express-mongo-sanitize');
const xss = require('xss-clean');
const e = require('express');
const multer = require('multer');
const fs = require('fs');
const crypto = require('crypto');
const {
    S3Client,
    PutObjectCommand,
    GetObjectCommand,
    DeleteObjectCommand
} = require('@aws-sdk/client-s3');
const app = express();
const bcrypt = require('bcrypt');
const { type } = require('os');
const JWT_SECRET = process.env.JWT_SECRET;
const LEGACY_UPLOAD_DIR = path.join(__dirname, 'public/uploads');
const DEFAULT_DATA_DIR = process.env.VERCEL ? '/tmp/bgpl' : __dirname;
const UPLOAD_DIR = process.env.UPLOAD_DIR || path.join(DEFAULT_DATA_DIR, 'uploads');
const PRIVATE_UPLOAD_DIR = process.env.PRIVATE_UPLOAD_DIR || path.join(DEFAULT_DATA_DIR, 'private-uploads');
const OBJECT_STORAGE = process.env.OBJECT_STORAGE || 'local';
const MAX_UPLOAD_SIZE = 5 * 1024 * 1024;
const s3Client = OBJECT_STORAGE === 's3'
    ? new S3Client({
        region: process.env.S3_REGION || 'us-east-1',
        ...(process.env.S3_ENDPOINT ? {
            endpoint: process.env.S3_ENDPOINT,
            forcePathStyle: true
        } : {}),
        credentials: process.env.S3_ACCESS_KEY_ID && process.env.S3_SECRET_ACCESS_KEY
            ? {
                accessKeyId: process.env.S3_ACCESS_KEY_ID,
                secretAccessKey: process.env.S3_SECRET_ACCESS_KEY
            }
            : undefined
    })
    : null;

if (!['local', 's3'].includes(OBJECT_STORAGE)) {
    throw new Error('OBJECT_STORAGE must be either "local" or "s3".');
}
if (OBJECT_STORAGE === 's3' && (!process.env.S3_BUCKET || !process.env.S3_ACCESS_KEY_ID || !process.env.S3_SECRET_ACCESS_KEY)) {
    throw new Error('S3_BUCKET, S3_ACCESS_KEY_ID, and S3_SECRET_ACCESS_KEY are required for object storage.');
}
if (process.env.VERCEL && OBJECT_STORAGE !== 's3') {
    throw new Error('Vercel deployments require OBJECT_STORAGE=s3 for persistent uploads.');
}


// 1. Trust proxy first (required behind Nginx / Cloudflare / VPS reverse proxy)
app.set('trust proxy', 1);

// 2. Core security & body parsing
app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors({ origin: process.env.CLIENT_URL || false }));
app.use(express.json({ limit: '1mb' }));
app.use(mongoSanitize());
app.use(xss());

// 3. Dedicated route limiters
const authOrWriteLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    max: 100,
    message: { error: 'Too many requests from this IP. Please try again after 15 minutes.' },
    standardHeaders: true,
    legacyHeaders: false,
    skip: (req) => req.method === 'GET' || req.path.startsWith('/auction/live')
});

const adminLoginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 10,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Too many login attempts. Please try again later.' }
});

const overlayPollLimiter = rateLimit({
    windowMs: 1 * 60 * 1000, // 1 minute
    max: 120,
    message: { error: 'Overlay polling rate limit exceeded.' },
    standardHeaders: true,
    legacyHeaders: false
});

app.use('/api/auction/live', overlayPollLimiter);
app.use('/api/register', authOrWriteLimiter);

// 4. General /api/ limiter (skips high-frequency auction & config routes)
const SKIPPED_API_PREFIXES = [
    '/api/auction/live',
    '/api/bid-slabs',
    '/api/admin/bid-slabs',
    '/api/admin/registrant',
    '/api/social-links',
    '/api/admin/social-links',
    '/api/public/dataall'
];

app.use('/api/', rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    max: 600, // Enough headroom for active multi-tab admin & public usage
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Too many requests from this IP. Please try again after 15 minutes.' },
    skip: (req) => SKIPPED_API_PREFIXES.some((prefix) => req.originalUrl.startsWith(prefix))
}));
// Ensure the uploads directory exists
fs.mkdirSync(UPLOAD_DIR, { recursive: true });
fs.mkdirSync(PRIVATE_UPLOAD_DIR, { recursive: true });
if (!s3Client && fs.existsSync(LEGACY_UPLOAD_DIR)) {
    for (const filename of fs.readdirSync(LEGACY_UPLOAD_DIR)) {
        if (!/^(aadharPhoto|paymentScreenshot)-[a-zA-Z0-9._-]+$/.test(filename)) continue;
        const source = path.join(LEGACY_UPLOAD_DIR, filename);
        const destination = path.join(PRIVATE_UPLOAD_DIR, filename);
        if (fs.statSync(source).isFile() && !fs.existsSync(destination)) {
            fs.renameSync(source, destination);
        }
    }
}

// Configure Multer storage
const storage = multer.diskStorage({
    destination: (req, file, cb) => {
        const isPrivate = ['aadharPhoto', 'paymentScreenshot'].includes(file.fieldname);
        cb(null, isPrivate ? PRIVATE_UPLOAD_DIR : UPLOAD_DIR);
    },
    filename: (req, file, cb) => {
        const uniqueSuffix = Date.now() + '-' + Math.round(Math.random() * 1E9);
        const extension = {
            'image/jpeg': '.jpg',
            'image/png': '.png',
            'image/webp': '.webp',
            'image/gif': '.gif'
        }[file.mimetype];
        cb(null, file.fieldname + '-' + uniqueSuffix + extension);
    }
});

const upload = multer({
    storage,
    limits: { fileSize: MAX_UPLOAD_SIZE, files: 4 },
    fileFilter: (req, file, cb) => {
        if (!['image/jpeg', 'image/png', 'image/webp', 'image/gif'].includes(file.mimetype)) {
            return cb(new Error('Only JPEG, PNG, WebP, and GIF uploads are allowed.'));
        }
        cb(null, true);
    }
});

function isPrivateUploadName(filename) {
    return /^(aadharPhoto|paymentScreenshot)-[a-zA-Z0-9._-]+$/.test(filename);
}

function getSafePrivateUploadPath(filename) {
    if (!isPrivateUploadName(filename) || path.basename(filename) !== filename) return null;
    return path.join(PRIVATE_UPLOAD_DIR, filename);
}

function verifyJwtToken(token) {
    if (!JWT_SECRET || !token) return null;
    try {
        return jwt.verify(token, JWT_SECRET);
    } catch {
        return null;
    }
}

const verifyAdminJwt = (req, res, next) => {
    if (!JWT_SECRET) return res.status(503).json({ error: 'Admin authentication is not configured.' });
    const authHeader = req.headers['authorization'] || '';
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : '';
    const user = verifyJwtToken(token);
    if (!user || user.role !== 'admin') {
        return res.status(403).json({ error: 'Invalid or expired admin session.' });
    }
    req.user = user;
    next();
};

app.get('/uploads/:filename', (req, res) => {
    const filename = path.basename(req.params.filename);
    if (filename !== req.params.filename || isPrivateUploadName(filename)) {
        return res.status(404).json({ error: 'File not found.' });
    }
    if (s3Client) {
        if (!/^[a-zA-Z][a-zA-Z0-9_-]*-\d+-\d+\.(jpg|png|webp|gif)$/i.test(filename)) {
            return res.status(404).json({ error: 'File not found.' });
        }
        return sendStoredUpload(filename, null, res).catch(err => {
            if (err.name === 'NoSuchKey' || err.$metadata?.httpStatusCode === 404) {
                return res.status(404).json({ error: 'File not found.' });
            }
            console.error('Public upload fetch failed:', err);
            res.status(500).json({ error: 'Could not load upload.' });
        });
    }
    const candidates = [path.join(UPLOAD_DIR, filename)];
    if (UPLOAD_DIR !== LEGACY_UPLOAD_DIR) candidates.push(path.join(LEGACY_UPLOAD_DIR, filename));
    const filePath = candidates.find(candidate => fs.existsSync(candidate));
    if (!filePath) return res.status(404).json({ error: 'File not found.' });
    res.sendFile(filePath);
});

app.get('/api/admin/private-uploads/:filename', verifyAdminJwt, (req, res) => {
    const filePath = getSafePrivateUploadPath(req.params.filename);
    if (!filePath || (!s3Client && !fs.existsSync(filePath))) {
        return res.status(404).json({ error: 'File not found.' });
    }
    res.set('Cache-Control', 'private, no-store');
    res.set('X-Content-Type-Options', 'nosniff');
    res.set('Content-Disposition', 'inline');
    sendStoredUpload(req.params.filename, filePath, res).catch(err => {
        if (err.name === 'NoSuchKey' || err.$metadata?.httpStatusCode === 404) {
            return res.status(404).json({ error: 'File not found.' });
        }
        console.error('Admin private upload fetch failed:', err);
        res.status(500).json({ error: 'Could not load private upload.' });
    });
});

app.get('/api/profile/private-uploads/:id/:filename', (req, res) => {
    const filePath = getSafePrivateUploadPath(req.params.filename);
    const payload = verifyJwtToken(req.query.token);
    if (
        !filePath ||
        !payload ||
        payload.scope !== 'private-upload' ||
        payload.registrantId !== req.params.id ||
        !mongoose.Types.ObjectId.isValid(req.params.id)
    ) {
        return res.status(403).json({ error: 'Private file access denied.' });
    }
    Registrant.findById(req.params.id)
        .select('aadharPhotoUrl paymentScreenshotUrl')
        .lean()
        .then(registrant => {
            const expectedPath = `/uploads/${req.params.filename}`;
            if (!registrant || ![registrant.aadharPhotoUrl, registrant.paymentScreenshotUrl].includes(expectedPath) || (!s3Client && !fs.existsSync(filePath))) {
                return res.status(404).json({ error: 'File not found.' });
            }
            res.set('Cache-Control', 'private, no-store');
            res.set('X-Content-Type-Options', 'nosniff');
            res.set('Content-Disposition', 'inline');
            sendStoredUpload(req.params.filename, filePath, res).catch(sendErr => {
                if (sendErr.name === 'NoSuchKey' || sendErr.$metadata?.httpStatusCode === 404) {
                    return res.status(404).json({ error: 'File not found.' });
                }
                console.error('Profile private upload fetch failed:', sendErr);
                res.status(500).json({ error: 'Could not load private file.' });
            });
        })
        .catch(err => {
            console.error('Private profile file lookup failed:', err);
            res.status(500).json({ error: 'Could not load private file.' });
        });
});
// Serve static frontend files from the 'public' directory
app.use(express.static(path.join(__dirname, 'public')));

// Explicit page navigation routes for multi-page static site
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));
app.get('/directory', (req, res) => res.sendFile(path.join(__dirname, 'public', 'directory.html')));
app.get('/register', (req, res) => res.sendFile(path.join(__dirname, 'public', 'register.html')));
app.get('/edit-profile', (req, res) => res.sendFile(path.join(__dirname, 'public', 'edit-profile.html')));
app.get('/admin', (req, res) => res.sendFile(path.join(__dirname, 'public', 'admin-login.html')));
app.get('/admin/dashboard', (req, res) => res.sendFile(path.join(__dirname, 'public', 'admin-dashboard2.html')));
app.get('/auction', (req, res) => res.sendFile(path.join(__dirname, 'public', 'auction-overlay.html')));
app.get('/projector', (req, res) => res.sendFile(path.join(__dirname, 'public', 'auction-projector.html')));
app.get('/admin/scorer', (req, res) => res.sendFile(path.join(__dirname, 'public', 'live-scorer.html')));
app.get('/live-score', (req, res) => res.sendFile(path.join(__dirname, 'public', 'live-scoreboard.html')));
app.get('/match-overlay', (req, res) => res.sendFile(path.join(__dirname, 'public', 'match-overlay.html')));

// ==========================================
// 2. DATABASE CONNECTION
// ==========================================
// Add this helper function below mongoose.connect
async function seedDefaultContent() {
    try {
        const aboutCount = await About.countDocuments();
        if (aboutCount === 0) {
            await About.create({
                title: "About the League",
                content: "The Bamundi Gram Premier League (BGPL) is the flagship local cricket tournament bringing together talented players, passionate cricket enthusiasts, and village sports lovers to foster grassroots talent and community unity."
            });
        }
        const ruleCount = await Rule.countDocuments();
        if (ruleCount === 0) {
            await Rule.insertMany([
                { ruleNumber: 1, title: "Player Verification", description: "All registered players must submit identity details for verification before the live auction phase." },
                { ruleNumber: 2, title: "Umpire Decision", description: "Umpires' decisions on the field are final and binding. Unsportsmanlike conduct leads to penalties." },
                { ruleNumber: 3, title: "Auction & Base Price", description: "Base price for approved players starts at ₹300. Franchise owners must stay within purse limits." },
                { ruleNumber: 4, title: "Match Timings", description: "Teams must report 30 minutes prior to scheduled match timings. Strict adherence to time is mandatory." }
            ]);
        }
        const feesCount = await FeeConfig.findOne({ key: 'tournament_settings' });
        if (!feesCount) {
            await FeeConfig.create({
                key: 'tournament_settings',
                playerFee: 200,
                ownerFee: 2000,
                bothFee: 2200,
                upiId: 'bgpl2027@upi',
                qrCodeUrl: '/uploads/qr-default.png'
            });
        }

    } catch (err) {
        console.error("Default content seeding failed:", err);
    }
}

mongoose.connect(process.env.MONGO_URI || 'mongodb://127.0.0.1:27017/bgpl_tournament')
  .then(async () => {
    console.log('Secure MongoDB Connected');
    await seedDefaultContent();
    await seedDefaultPrizes();
  })
  .catch(err => console.error('MongoDB Connection Error:', err));


// ==========================================
// 3. DATABASE SCHEMAS & MODELS
// ==========================================
// Hash password before saving new registration

// Player & Team Owner Schema (With Masked Identity Protection & Edit Queue)
const registrantSchema = new mongoose.Schema({
    playerId: { 
        type: String, 
        unique: true, 
        index: true 
    },
    fullName: { type: String, required: true, trim: true },
    role: { type: String, enum: ['Player', 'Team Owner', 'Both'], required: true },
    phone: { type: String, required: true, unique: true },
    email: { 
        type: String, 
        unique: true, 
        sparse: true, // Allows multiple documents to have no email (null/undefined)
        lowercase: true,
        trim: true,
        set: v => v === '' ? undefined : v // Converts empty strings to undefined automatically
    },
    password: { type: String, required: true },
    aadhaar: { type: String, required: true },
    age: { type: Number, default: 0 },
    address: { type: String, default: '' },
    description: { type: String, default: '' },
    status: { type: String, enum: ['Pending', 'Approved', 'Rejected'], default: 'Pending' },
    auctionStatus: { type: String, enum: ['Unsold', 'Bidding', 'Sold'], default: 'Unsold' },
    category: { type: String, enum: ['Batsman', 'Bowler', 'All-Rounder','Wicket-Keeper','Wicket-Keeper + Batsman'], default: 'All-Rounder' },
    basePrice: { type: Number, default: 300 },
    soldPrice: { type: Number, default: 0 },
    teamName: { type: String, default: '' },
    assignedTeam: { type: String, default: '' },
    teamDesignation: { type: String, default: '' },
    photoUrl: { type: String, default: '' },
    aadharPhotoUrl: { type: String, default: '' },
    teamLogoUrl: { type: String, default: '' },
    walletBalance: {type: Number, default: 0},
    paymentScreenshotUrl: { type: String, default: '' },
    paymentVerified: { type: Boolean, default: false },
    style : { type: String, enum: ['Right-Handed', 'Left-Handed'], default: 'Right-Handed' },
    jerseySize : { type: String, enum: ['S', 'M', 'L', 'XL','XXL'], default: 'M' },
    soldAt: { type: Date, default: null },
    statusChangedAt: { type: Date, default: null },
    pendingEdit: {
        fullName: { type: String, trim: true },
        aadhaar: { type: String },
        hasPendingChanges: { type: Boolean, default: false }
    },
    createdAt: { type: Date, default: Date.now }
});
registrantSchema.index({ auctionStatus: 1, statusChangedAt: -1 });
registrantSchema.index({ status: 1, role: 1, createdAt: -1 });
registrantSchema.index({ assignedTeam: 1, auctionStatus: 1 });
registrantSchema.index({ role: 1, teamName: 1 });
registrantSchema.index({ createdAt: -1, _id: -1 });
// Middleware to auto-generate playerId ONLY on document creation
registrantSchema.pre('validate', function() {
    if (this.isNew && !this.playerId) {
        this.playerId = `BGPL-${crypto.randomBytes(8).toString('hex').toUpperCase()}`;
    }
});
const noticeSchema = new mongoose.Schema({
    title: { type: String, required: true },
    content: { type: String, required: true },
    category: { type: String, enum: ['Urgent', 'Match', 'Auction', 'General'], default: 'General' },
    createdAt: { type: Date, default: Date.now }
});

const matchSchema = new mongoose.Schema({
    teamA: { type: String, required: true },
    teamB: { type: String, required: true },
    venue: { type: String, required: true },
    matchDate: { type: Date, required: true },
    oversPerInnings: { type: Number, default: 20, min: 1, max: 50 },
    tossWinner: { type: String, default: '' },
    tossDecision: { type: String, enum: ['', 'bat', 'bowl'], default: '' },
    liveScore: { type: mongoose.Schema.Types.Mixed, default: null },
    scoreRevision: { type: Number, default: 0 },
    status: { type: String, enum: ['Scheduled', 'Live', 'Completed'], default: 'Scheduled' },
    result: { type: String, default: 'TBD' }
});

// --- Schemas & Models ---
const prizeSchema = new mongoose.Schema({
    title: { type: String, required: true },
    amount: { type: Number, required: true },
    perks: { type: String, default: '' },
    order: { type: Number, default: 0 }
});

// Seed default prizes on startup if none exist
async function seedDefaultPrizes() {
    const count = await Prize.countDocuments();
    if (count === 0) {
        await Prize.insertMany([
            { title: '1st Champions', amount: 50000, perks: 'Grand Trophy + Gold Medals', order: 1 },
            { title: '2nd Runners-Up', amount: 25000, perks: 'Runner Trophy + Silver Medals', order: 2 },
            { title: 'Man of the Tournament', amount: 5000, perks: 'Individual Trophy & Kit', order: 3 }
        ]);
    }
}

const committeeSchema = new mongoose.Schema({
    name: { type: String, required: true },
    designation: { type: String, required: true },
    phone: { type: String, required: true },
    photoUrl: { type: String, default: '' },
    order: { type: Number, default: 0 }
});

const slideSchema = new mongoose.Schema({
    imageUrl: { type: String, required: true },
    caption: { type: String, default: '' },
    order: { type: Number, default: 0 }
});
const ruleSchema = new mongoose.Schema({
    ruleNumber: { type: Number, required: true },
    title: { type: String, required: true },
    description: { type: String, required: true }
});

const aboutSchema = new mongoose.Schema({
    title: { type: String, default: 'About the League' },
    content: { type: String, required: true }
});
const feesSchema = new mongoose.Schema({
    key: { type: String, default: 'tournament_settings', unique: true },
    playerFee: { type: Number, default: 200 },
    ownerFee: { type: Number, default: 2000 },
    bothFee: { type: Number, default: 2200 },
    upiId: { type: String, default: 'bgpl2027@upi' },
    qrCodeUrl: { type: String, default: '/uploads/qr-default.png' }
});
const bidIncrementSlabSchema = new mongoose.Schema({
    minPrice: { type: Number, required: true, min: 0 },      // Inclusive lower bound (e.g., 0, 1000, 2000)
    maxPrice: { type: Number, default: null },             // Exclusive upper bound (null = infinity / above)
    increment: { type: Number, required: true, min: 1 },     // Step added per team click (e.g., 100, 200, 500)
    order: { type: Number, default: 0 }
});

const socialLinkSchema = new mongoose.Schema({
    key: { type: String, required: true, unique: true, trim: true, lowercase: true }, // 'live_auction', 'facebook'
    label: { type: String, required: true, trim: true },
    subtitle: { type: String, default: '', trim: true },
    url: { type: String, required: true, trim: true },
    isActive: { type: Boolean, default: true },
    order: { type: Number, default: 0 }
}, { timestamps: true });



registrantSchema.pre('save', async function() {
    if (!this.isModified('password')) return;
    this.password = await bcrypt.hash(this.password, 10);
});
const Rule = mongoose.model('Rule', ruleSchema);
const About = mongoose.model('About', aboutSchema);
const Registrant = mongoose.model('Registrant', registrantSchema);
const Notice = mongoose.model('Notice', noticeSchema);
const Match = mongoose.model('Match', matchSchema);
const Prize = mongoose.model('Prize', prizeSchema);
const Committee = mongoose.model('Committee', committeeSchema);
const Slide = mongoose.model('Slide', slideSchema);
const FeeConfig = mongoose.model('FeeConfig', feesSchema);
const BidIncrementSlab = mongoose.model('BidIncrementSlab', bidIncrementSlabSchema);
const SocialLink = mongoose.model('SocialLink', socialLinkSchema);
// ==========================================
// 4. AUTHENTICATION & JWT MIDDLEWARE
// ==========================================

// Admin Login Route
app.post('/api/admin/login', adminLoginLimiter, (req, res) => {
    const { username, pin } = req.body;
    const expectedUser = process.env.ADMIN_USER;
    const expectedPin = process.env.ADMIN_PLAINTEXT_PIN;

    if (!JWT_SECRET || !expectedUser || !expectedPin || JWT_SECRET === 'supersecret_jwt_key') {
        return res.status(503).json({ error: 'Admin authentication is not configured.' });
    }
    if (username === expectedUser && pin === expectedPin) {
        const token = jwt.sign({ role: 'admin' }, JWT_SECRET, { expiresIn: '6h' });
        return res.json({ success: true, token });
    }
    res.status(401).json({ error: 'Invalid admin credentials.' });
});

// ==========================================
// 5. PUBLIC API ROUTES
// ==========================================

// Get all public tournament information
app.get('/api/public/data', async (req, res) => {
    try {
        const { filter } = req.query;
        const notices = await Notice.find().sort({ createdAt: -1 });
        const matches = await Match.find({ status: 'Scheduled' }).sort({ matchDate: 1 });
        const prizes = await Prize.find({}).sort({ order: 1, amount: -1 });
        const committee = await Committee.find({}).sort({ order: 1 });
        const slides = await Slide.find().sort({ order: 1 });
        //const approvedPlayers = await Registrant.find({ status: 'Approved' }).select('-__v');
        const rules = await Rule.find().sort({ ruleNumber: 1 });
        const about = await About.findOne() || { title: 'About the League', content: 'The Bamundi Gram Premier League (BGPL) brings together local cricket talent...' };
        // Build query filter based on request parameter
        let query = { status: 'Approved' };
        if (filter === 'Player') {
            query.role = { $in: ['Player', 'Both'] };
        } else if (filter === 'Owner') {
            query.role = { $in: ['Team Owner', 'Both'] };
        }
        else if (filter === 'Team') {

            query.$or = [
                { assignedTeam: { $exists: true, $ne: null, $ne: "" } },
                { teamName: { $exists: true, $ne: null, $ne: "" } }
            ];

        }
        const approvedPlayers = await Registrant.find(query)
            .select('playerId fullName role age address description status auctionStatus category basePrice soldPrice teamName assignedTeam teamDesignation photoUrl style jerseySize walletBalance soldAt statusChangedAt createdAt')
            .lean();
        res.json({ notices, matches, prizes, committee, slides, players: approvedPlayers, rules, about });
    } catch (err) {
        res.status(500).json({ error: 'Could not fetch tournament data.' });
    }
});


app.get('/api/public/dataall', async (req, res) => {
    res.set('Cache-Control', 'no-store');
    try {
        const { filter } = req.query;
        const notices = await Notice.find().sort({ createdAt: -1 });
        const matches = await Match.find({ status: 'Scheduled' }).sort({ matchDate: 1 });
        const prizes = await Prize.find({}).sort({ order: 1, amount: -1 });
        const committee = await Committee.find({}).sort({ order: 1 });
        const slides = await Slide.find().sort({ order: 1 });
        //const approvedPlayers = await Registrant.find({ status: 'Approved' }).select('-__v');
        const rules = await Rule.find().sort({ ruleNumber: 1 });
        const about = await About.findOne() || { title: 'About the League', content: 'The Bamundi Gram Premier League (BGPL) brings together local cricket talent...' };
        const socialLinks = await SocialLink.find({ isActive: true }).sort({ order: 1 }).lean();
        // Build query filter based on request parameter
        let query = { status: 'Approved' };
        if (filter === 'Player') {
            query.role = { $in: ['Player', 'Both'] };
        } else if (filter === 'Owner') {
            query.role = { $in: ['Team Owner', 'Both'] };
        }
        else if (filter === 'Team') {

            query.$or = [
                { assignedTeam: { $exists: true, $ne: null, $ne: "" } },
                { teamName: { $exists: true, $ne: null, $ne: "" } }
            ];

        }
        let approvedPlayers = await Registrant.find(query)
            .select('playerId fullName role phone email age address description status auctionStatus category basePrice soldPrice teamName assignedTeam teamDesignation photoUrl teamLogoUrl paymentVerified style jerseySize walletBalance soldAt statusChangedAt createdAt')
            .lean();
        approvedPlayers = approvedPlayers.map((player) => {
        const walletBalance = typeof player.walletBalance === 'number' ? player.walletBalance : 0;
        const spent = (walletBalance!==0) ? Math.max(0, 20000 - walletBalance) : 0;

        return {
            ...player,
            spent,
        };
        });
        res.json({ notices, matches, prizes, committee, slides, players: approvedPlayers, rules, about, socialLinks });
    } catch (err) {
        res.status(500).json({ error: 'Could not fetch tournament data.' });
    }
});
// Submit New Player / Owner Registration
// Multi-field upload middleware
const registrationUploads = upload.fields([
    { name: 'photo', maxCount: 1 },
    { name: 'aadharPhoto', maxCount: 1 },
    { name: 'teamLogo', maxCount: 1 },
    { name: 'paymentScreenshot', maxCount: 1 }
]);

// --- 1. INITIAL REGISTRATION ROUTE ---
const REGISTRATION_DEADLINE = new Date(
    process.env.REGISTRATION_DEADLINE || '2026-12-18T23:59:59+05:30'
).getTime();
if (!Number.isFinite(REGISTRATION_DEADLINE)) {
    throw new Error('REGISTRATION_DEADLINE must be a valid date.');
}

async function cleanupUploadedFiles(files) {
    if (!files) return;
    for (const file of Object.values(files).flat()) {
        if (!file) continue;
        if (file.path) await fs.promises.unlink(file.path).catch(() => {});
        if (file.storedRemotely && s3Client) {
            await s3Client.send(new DeleteObjectCommand({
                Bucket: process.env.S3_BUCKET,
                Key: file.filename
            })).catch(err => console.error('Could not remove failed upload from object storage:', err));
        }
    }
}

async function persistUploadedFiles(files) {
    if (!files || !s3Client) return;
    const completed = [];
    try {
        for (const file of Object.values(files).flat()) {
            await s3Client.send(new PutObjectCommand({
                Bucket: process.env.S3_BUCKET,
                Key: file.filename,
                Body: fs.createReadStream(file.path),
                ContentType: file.mimetype
            }));
            file.storedRemotely = true;
            completed.push(file);
            await fs.promises.unlink(file.path);
            file.path = null;
        }
    } catch (err) {
        await cleanupUploadedFiles(
            Object.fromEntries(completed.map((file, index) => [`file-${index}`, [file]]))
        );
        throw err;
    }
}

async function deleteStoredUpload(filename) {
    if (!filename || !isPrivateUploadName(filename)) return;
    if (s3Client) {
        await s3Client.send(new DeleteObjectCommand({
            Bucket: process.env.S3_BUCKET,
            Key: filename
        }));
        return;
    }
    const filePath = getSafePrivateUploadPath(filename);
    if (filePath) await fs.promises.unlink(filePath).catch(err => {
        if (err.code !== 'ENOENT') throw err;
    });
}

async function sendStoredUpload(filename, localPath, res) {
    if (!s3Client) {
        return res.sendFile(localPath);
    }
    const object = await s3Client.send(new GetObjectCommand({
        Bucket: process.env.S3_BUCKET,
        Key: filename
    }));
    res.type(object.ContentType || 'application/octet-stream');
    if (object.ContentLength) res.set('Content-Length', String(object.ContentLength));
    object.Body.pipe(res);
}

async function migrateLegacyPrivateUploads() {
    if (!s3Client || !fs.existsSync(LEGACY_UPLOAD_DIR)) return;
    for (const filename of fs.readdirSync(LEGACY_UPLOAD_DIR)) {
        if (!isPrivateUploadName(filename)) continue;
        const source = path.join(LEGACY_UPLOAD_DIR, filename);
        if (!fs.statSync(source).isFile()) continue;
        await s3Client.send(new PutObjectCommand({
            Bucket: process.env.S3_BUCKET,
            Key: filename,
            Body: fs.createReadStream(source),
            ContentType: filename.endsWith('.png') ? 'image/png' :
                filename.endsWith('.webp') ? 'image/webp' :
                filename.endsWith('.gif') ? 'image/gif' : 'image/jpeg'
        }));
        await fs.promises.unlink(source);
    }
}

migrateLegacyPrivateUploads().catch(err => {
    console.error('Private upload migration failed:', err);
});
function verifyJwtAsync(token) {
    return new Promise((resolve) => {
        jwt.verify(token, process.env.JWT_SECRET, (err, decoded) => {
            if (err) return resolve(null);
            resolve(decoded || null);
        });
    });
}

function isAdminPayload(user) {
    if (!user) return false;
    const role = String(user.role || user.userType || '').toLowerCase();
    return (
        user.isAdmin === true ||
        role === 'admin' ||
        role === 'superadmin' ||
        Boolean(user.adminId)
    );
}

async function getOptionalAdminFromRequest(req) {
    const authHeader = req.headers['authorization'] || '';
    const parts = authHeader.trim().split(/\s+/);
    if (parts.length !== 2 || parts[0].toLowerCase() !== 'bearer') return null;
    if (!parts[1] || parts[1] === 'null' || parts[1] === 'undefined') return null;

    const user = await verifyJwtAsync(parts[1]);
    return isAdminPayload(user) ? user : null;
}

app.post('/api/register', registrationUploads, async (req, res) => {
    let keepUploadedFiles = false;
    try {
        // 1. Block registration once the deadline has passed
        const adminUser = await getOptionalAdminFromRequest(req);
        const isFromAdmin = Boolean(adminUser);

        if (!isFromAdmin && Date.now() >= REGISTRATION_DEADLINE) {
            await cleanupUploadedFiles(req.files);
            return res.status(403).json({
                error: 'Registration time is over. Submissions for BGPL 2027 are now closed.'
            });
        }
        const { fullName, role, age, phone, email, password, aadhaar, category, style, jerseySize, teamName, address, description } = req.body;

        if (!fullName || !phone || !aadhaar || !password) {
            return res.status(400).json({ error: 'Required identity or password fields missing.' });
        }
        const aadharFile = req.files && req.files['aadharPhoto'] && req.files['aadharPhoto'][0];
        if (!aadharFile) {
            return res.status(400).json({ error: 'Aadhaar photo is required.' });
        }
        const existing = await Registrant.findOne({ phone });
        if (existing) {
            return res.status(400).json({ error: 'A registration with this phone number already exists.' });
        }
        let walletBalance = 0;
                // Check if role is Team Owner or Both
        if (role === 'Team Owner' || role === 'Both') {
            walletBalance = 20000;
        }

        const lastFour = aadhaar.slice(-4);
        const maskedAadhaar = `XXXX-XXXX-${lastFour}`;

        const photoUrl = req.files && req.files['photo'] ? `/uploads/${req.files['photo'][0].filename}` : '';
        //const aadharPhotoUrl = req.files && req.files['photaadharPhotoo'] ? `/uploads/${req.files['aadharPhoto'][0].filename}` : '';
        const aadharPhotoUrl = `/uploads/${aadharFile.filename}`;
        const teamLogoUrl = req.files && req.files['teamLogo'] ? `/uploads/${req.files['teamLogo'][0].filename}` : '';
        const paymentScreenshotUrl = req.files && req.files['paymentScreenshot'] ? `/uploads/${req.files['paymentScreenshot'][0].filename}` : '';

        const registrant = new Registrant({
            fullName,
            role,
            age: Number(age) || 0,
            phone,
            email: email && email.trim() !== '' ? email.trim() : undefined,
            password, // Will be hashed automatically by pre-save hook
            aadhaar,
            category,
            style,
            jerseySize,
            teamName,
            address,
            description,
            photoUrl,
            aadharPhotoUrl,
            teamLogoUrl,
            paymentScreenshotUrl,
            walletBalance
        });

        await persistUploadedFiles(req.files);
        await registrant.save();
        keepUploadedFiles = true;
        res.status(201).json({ success: true, message: 'Registration submitted successfully!' });
    } catch (err) {
        await cleanupUploadedFiles(req.files);
        console.error("Registration error:", err);
        if (err.code === 11000) {
            return res.status(400).json({ error: 'A record with this phone or email already exists.' });
        }
        res.status(500).json({ error: 'Registration submission failed.' });
    } finally {
        if (!keepUploadedFiles) await cleanupUploadedFiles(req.files);
    }
});

// --- 2. AUTHENTICATE & FETCH PROFILE FOR EDITING ---
app.post('/api/register/auth', async (req, res) => {
    try {
        const { identifier, password } = req.body; // identifier can be phone or email
        if (!identifier || !password) {
            return res.status(400).json({ error: 'Please provide phone/email and password.' });
        }

        const cleanIdentifier = String(identifier).trim();
        const registrant = await Registrant.findOne({
            $or: [{ phone: cleanIdentifier }, { email: cleanIdentifier.toLowerCase() }]
        });

        if (!registrant) {
            return res.status(404).json({ error: 'Registrant not found.' });
        }
        
        const isMatch = await bcrypt.compare(password, registrant.password);
        if (!isMatch) {
            return res.status(401).json({ error: 'Incorrect password.' });
        }

        // Return user data (excluding password) for pre-filling the edit form
        const userData = registrant.toObject();
        
        delete userData.password;
        const privateUploadToken = JWT_SECRET
            ? jwt.sign(
                { scope: 'private-upload', registrantId: String(registrant._id) },
                JWT_SECRET,
                { expiresIn: '10m' }
            )
            : '';
        res.json({ success: true, registrant: userData, privateUploadToken });
    } catch (err) {
        res.status(500).json({ error: 'Authentication failed.' });
    }
});

// --- 3. SECURE PROFILE UPDATE ROUTE ---
app.put('/api/register/:id', registrationUploads, async (req, res) => {
    let keepUploadedFiles = false;
    try {
        const { id } = req.params;
        const { fullName, role, age, phone, email, password, newPassword, teamName, address, aadhaar, description, category, style, jerseySize } = req.body;
        if (!mongoose.Types.ObjectId.isValid(id)) {
            await cleanupUploadedFiles(req.files);
            return res.status(400).json({ error: 'Invalid registrant ID.' });
        }
        const adminUser = await getOptionalAdminFromRequest(req);
        const requestedAdminEdit = req.body.adminEdit === 'true' || req.body.adminEdit === true;
        const adminEdit = Boolean(adminUser) && requestedAdminEdit;
        
        const registrant = await Registrant.findById(id);
        if (!registrant) {
            return res.status(404).json({ error: 'Registrant not found.' });
        }
        if (!adminEdit && role && role !== registrant.role) {
            return res.status(403).json({ error: 'Contact an administrator to change your registration role.' });
        }

        if (!adminEdit) {
            if (!password) {
                return res.status(400).json({ error: 'Current password is required to save changes.' });
            }

            const plainPassword = String(Array.isArray(password) ? password[0] : password || '').trim();
            const storedHash = String(registrant.password || '').trim();

            if (!storedHash) {
                return res.status(400).json({ error: 'No password found for this account.' });
            }

            const isMatch = await bcrypt.compare(plainPassword, storedHash);
            if (!isMatch) {
                return res.status(401).json({ error: 'Incorrect password. Update denied.' });
            }
            
        }

        // Update fields if provided
        if (fullName) registrant.fullName = fullName;
        if (role) registrant.role = role;
        if (age) registrant.age = Number(age);
        if (phone) registrant.phone = phone;
        if (aadhaar && aadhaar.length >= 4) registrant.aadhaar = aadhaar;
        if (email !== undefined) registrant.email = email.trim() !== '' ? email.trim() : undefined;
        if (address) registrant.address = address;
        if (description) registrant.description = description;
        if (category) registrant.category = category;
        if (style) registrant.style = style;
        if (jerseySize) registrant.jerseySize = jerseySize;
        if (teamName) registrant.teamName = teamName;
        if (newPassword && newPassword.trim() !== '') {
            const cleanNewPass = String(Array.isArray(newPassword) ? newPassword[0] : newPassword).trim();
            registrant.password = cleanNewPass; 
        }

        if (req.files && req.files['photo']) {
            registrant.photoUrl = `/uploads/${req.files['photo'][0].filename}`;
        }
        if (req.files && req.files['aadharPhoto']) {
            registrant.aadharPhotoUrl = `/uploads/${req.files['aadharPhoto'][0].filename}`;
        }
        if (req.files && req.files['teamLogo']) {
            registrant.teamLogoUrl = `/uploads/${req.files['teamLogo'][0].filename}`;
        }
        if (req.files && req.files['paymentScreenshot']) {
            registrant.paymentScreenshotUrl = `/uploads/${req.files['paymentScreenshot'][0].filename}`;
        }

        await persistUploadedFiles(req.files);
        await registrant.save();
        keepUploadedFiles = true;
        res.json({ success: true, message: 'Profile updated successfully!' });
    } catch (err) {
        await cleanupUploadedFiles(req.files);
        console.error("Update error:", err);
        res.status(500).json({ error: 'Failed to update profile.' });
    } finally {
        if (!keepUploadedFiles) await cleanupUploadedFiles(req.files);
    }
});

// Self-Service Profile Edit Request (Staged until Admin approval)
app.post('/api/profile/request-edit', async (req, res) => {
    try {
        const { phone, password, fullName, aadhaar } = req.body;
        if (!phone || !password) return res.status(400).json({ error: 'Phone number and password are required.' });

        const registrant = await Registrant.findOne({ phone });
        if (!registrant) return res.status(404).json({ error: 'Profile not found.' });
        if (!await bcrypt.compare(String(password), registrant.password)) {
            return res.status(401).json({ error: 'Incorrect password.' });
        }
        if (!fullName && !aadhaar) {
            return res.status(400).json({ error: 'Provide a name or Aadhaar change to submit.' });
        }
        registrant.pendingEdit = {
            ...(fullName ? { fullName: String(fullName).trim() } : {}),
            ...(aadhaar ? { aadhaar: String(aadhaar).trim() } : {}),
            hasPendingChanges: true
        };

        await registrant.save();
        res.json({ success: true, message: 'Edit request submitted for admin approval.' });
    } catch (err) {
        res.status(500).json({ error: 'Failed to submit edit request.' });
    }
});
// Public API to fetch configuration
app.get('/api/public/config', async (req, res) => {
    try {
        const config = await FeeConfig.findOne({ key: 'tournament_settings' }) || {
            playerFee: 200, ownerFee: 2000, bothFee: 2200, upiId: 'bgpl2027@upi', qrCodeUrl: ''
        };
        const configData = config.toObject ? config.toObject() : config;
        res.json({
            ...configData,
            registrationDeadline: new Date(REGISTRATION_DEADLINE).toISOString()
        });
    } catch (err) {
        res.status(500).json({ error: 'Could not fetch tournament configuration.' });
    }
});


// ==========================================
// 6. ADMIN PROTECTED ROUTES (JWT REQUIRED)
// ==========================================

// Get Analytics Overview
app.get('/api/admin/analytics', verifyAdminJwt, async (req, res) => {
    try {
        const totalPlayers = await Registrant.countDocuments({ role: { $in: ['Player', 'Both'] } });
        const totalOwners = await Registrant.countDocuments({ role: { $in: ['Team Owner', 'Both'] } });
        const pendingApprovals = await Registrant.countDocuments({ status: 'Pending' });
        const pendingEditsCount = await Registrant.countDocuments({ 'pendingEdit.hasPendingChanges': true });
        
        res.json({
            registrations: { totalPlayers, totalOwners, pendingApprovals, pendingEditsCount },
            upcomingMatchesCount: await Match.countDocuments({ status: 'Scheduled' }),
            totalNotices: await Notice.countDocuments()
        });
    } catch (err) {
        res.status(500).json({ error: 'Failed to generate analytics.' });
    }
});
// Rules CRUD
app.post('/api/admin/rules', verifyAdminJwt, async (req, res) => {
    const rule = new Rule(req.body);
    await rule.save();
    res.status(201).json({ success: true, rule });
});

app.put('/api/admin/rules/:id', verifyAdminJwt, async (req, res) => {
    const updated = await Rule.findByIdAndUpdate(req.params.id, req.body, { returnDocument: 'after' });
    res.json({ success: true, updated });
});

app.delete('/api/admin/rules/:id', verifyAdminJwt, async (req, res) => {
    await Rule.findByIdAndDelete(req.params.id);
    res.json({ success: true, message: 'Rule deleted.' });
});

// About Section Update
app.post('/api/admin/about', verifyAdminJwt, async (req, res) => {
    let about = await About.findOne();
    if (about) {
        about.title = req.body.title || about.title;
        about.content = req.body.content || about.content;
        await about.save();
    } else {
        about = new About(req.body);
        await about.save();
    }
    res.json({ success: true, about });
});
// Get All Registrants
app.get('/api/admin/registrants', verifyAdminJwt, async (req, res) => {
    try {
        const hasPagination = req.query.page !== undefined || req.query.limit !== undefined;
        const page = Math.max(1, Number.parseInt(req.query.page, 10) || 1);
        const limit = Math.min(100, Math.max(1, Number.parseInt(req.query.limit, 10) || 50));
        let query = Registrant.find()
            .select('-password')
            .sort({ createdAt: -1, _id: -1 });
        if (hasPagination) query = query.skip((page - 1) * limit).limit(limit);
        const [registrants, total] = await Promise.all([
            query.lean(),
            hasPagination ? Registrant.countDocuments() : Promise.resolve(null)
        ]);
        res.json(hasPagination ? {
            registrants,
            total,
            page,
            limit,
            pages: Math.ceil(total / limit)
        } : registrants);
    } catch (err) {
        res.status(500).json({ error: 'Could not fetch registrants list.' });
    }
});

app.get('/api/admin/auction-teams', verifyAdminJwt, async (req, res) => {
    try {
        const [owners, soldSquads] = await Promise.all([
            Registrant.find({
                role: { $in: ['Team Owner', 'Both'] },
                teamName: { $nin: [null, '', 'None'] }
            })
                .select('fullName role status teamName teamLogoUrl walletBalance')
                .sort({ teamName: 1, createdAt: 1, _id: 1 })
                .lean(),
            Registrant.aggregate([
                {
                    $match: {
                        auctionStatus: { $regex: /^sold$/i },
                        assignedTeam: { $nin: [null, '', 'None'] }
                    }
                },
                {
                    $group: {
                        _id: {
                            $toLower: {
                                $trim: { input: '$assignedTeam' }
                            }
                        },
                        count: { $sum: 1 }
                    }
                }
            ])
        ]);
        res.set('Cache-Control', 'private, no-store');
        res.json({
            owners,
            squadCounts: Object.fromEntries(soldSquads.map(({ _id, count }) => [_id, count]))
        });
    } catch (err) {
        console.error('Admin auction team fetch error:', err);
        res.status(500).json({ error: 'Could not fetch auction team owners.' });
    }
});

app.post('/api/admin/registrants/:id/handle-edits', verifyAdminJwt, async (req, res) => {
    if (!mongoose.Types.ObjectId.isValid(req.params.id)) {
        return res.status(400).json({ error: 'Invalid registrant ID.' });
    }
    const { action } = req.body;
    if (!['approve', 'reject'].includes(action)) {
        return res.status(400).json({ error: 'Action must be approve or reject.' });
    }
    try {
        const registrant = await Registrant.findById(req.params.id);
        if (!registrant) return res.status(404).json({ error: 'Registrant not found.' });
        if (!registrant.pendingEdit?.hasPendingChanges) {
            return res.status(409).json({ error: 'No pending profile edit exists.' });
        }
        if (action === 'approve') {
            if (registrant.pendingEdit.fullName) registrant.fullName = registrant.pendingEdit.fullName;
            if (registrant.pendingEdit.aadhaar) registrant.aadhaar = registrant.pendingEdit.aadhaar;
        }
        registrant.pendingEdit = undefined;
        await registrant.save();
        res.json({ success: true, message: `Profile edit ${action}d successfully.` });
    } catch (err) {
        console.error('Profile edit approval failed:', err);
        res.status(500).json({ error: 'Could not process profile edit.' });
    }
});

// Approve or Reject Staged Profile Edits


// Update Registrant (Approval Status / Auction Prices)
// app.put('/api/admin/registrant/:id', verifyAdminJwt, async (req, res) => {
//     try {
//         const updated = await Registrant.findByIdAndUpdate(req.params.id, req.body, { returnDocument: 'after' });
//         res.json({ success: true, updated });
//     } catch (err) {
//         res.status(500).json({ error: 'Failed to update record.' });
//     }
// });
// Update Registrant (Approval Status / Auction Prices & Wallet Deduction)
const toNum = (val) => {
    if (val === null || val === undefined) return 0;
    if (typeof val.toNumber === 'function') return val.toNumber();
    const n = Number(val);
    return Number.isFinite(n) ? n : 0;
};
const escapeRegex = (str) => String(str || '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
async function findTeamOwnerByName(teamName, session) {
    const clean = String(teamName || '').trim().replace(/\s+/g, ' ');
    if (!clean || clean.toLowerCase() === 'none') return null;

    // Build regex that ignores leading/trailing spaces and collapses internal whitespace
    const flexiblePattern = clean
        .split(' ')
        .map(escapeRegex)
        .join('\\s+');

    const regex = new RegExp(`^\\s*${flexiblePattern}\\s*$`, 'i');

    // 1. Prefer Approved Team Owner / Both
    let ownerQuery = Registrant.findOne({
        role: { $in: ['Team Owner', 'Both'] },
        status: 'Approved',
        teamName: { $regex: regex }
    });
    if (session) ownerQuery = ownerQuery.session(session);
    let owner = await ownerQuery;

    // 2. Fallback to any Team Owner / Both matching that teamName
    if (!owner) {
        let fallbackQuery = Registrant.findOne({
            role: { $in: ['Team Owner', 'Both'] },
            teamName: { $regex: regex }
        });
        if (session) fallbackQuery = fallbackQuery.session(session);
        owner = await fallbackQuery;
    }

    return owner;
}
// app.put('/api/admin/registrant/:id', verifyAdminJwt, async (req, res) => {
//     try {
//         const targetPlayer = await Registrant.findById(req.params.id);
//         if (!targetPlayer) {
//             return res.status(404).json({ error: 'Registrant not found.' });
//         }

//         const nextStatus = req.body.auctionStatus !== undefined
//             ? String(req.body.auctionStatus).trim()
//             : String(targetPlayer.auctionStatus || '').trim();

//         const nextSoldPrice = req.body.soldPrice !== undefined
//             ? Math.max(0, toNum(req.body.soldPrice))
//             : Math.max(0, toNum(targetPlayer.soldPrice));

//         const nextTeam = req.body.assignedTeam !== undefined
//             ? String(req.body.assignedTeam || '').trim()
//             : String(targetPlayer.assignedTeam || '').trim();

//         // Case-insensitive status checks
//         const prevWasSold = String(targetPlayer.auctionStatus || '').trim().toLowerCase() === 'sold';
//         const prevTeam = String(targetPlayer.assignedTeam || '').trim();
//         const prevPrice = Math.max(0, toNum(targetPlayer.soldPrice));
//         const hasPrevCharge = prevWasSold && Boolean(prevTeam) && prevPrice > 0;

//         const nextIsSold = nextStatus.toLowerCase() === 'sold';
//         const nextIsUnsold = nextStatus.toLowerCase() === 'unsold';
//         const hasNextCharge = nextIsSold && Boolean(nextTeam) && nextSoldPrice > 0;

//         const prevOwner = hasPrevCharge ? await findTeamOwnerByName(prevTeam) : null;
//         const nextOwner = hasNextCharge ? await findTeamOwnerByName(nextTeam) : null;

//         // STOP SILENT FAILURE: alert if player is Sold but no matching Team Owner exists
//         if (hasNextCharge && !nextOwner) {
//             return res.status(400).json({
//                 error: `Team owner not found for team "${nextTeam}". Check that the team name matches the Team Owner's record.`
//             });
//         }

//         const sameOwner =
//             prevOwner &&
//             nextOwner &&
//             prevOwner._id.toString() === nextOwner._id.toString();

//         // Validate wallet balance BEFORE mutating any wallet
//         if (hasNextCharge && nextOwner) {
//             let availableForNext = toNum(nextOwner.walletBalance);
//             if (sameOwner) {
//                 availableForNext += prevPrice;
//             }

//             if (availableForNext < nextSoldPrice) {
//                 return res.status(400).json({
//                     error: `Insufficient wallet balance for team owner "${nextOwner.fullName}" (${nextTeam}). Available: ₹${availableForNext}, Required: ₹${nextSoldPrice}`
//                 });
//             }
//         }

//         // Apply wallet adjustments atomically
//         if (sameOwner) {
//             const netDelta = nextSoldPrice - prevPrice;
//             if (netDelta !== 0) {
//                 await Registrant.findByIdAndUpdate(nextOwner._id, {
//                     $inc: { walletBalance: -netDelta }
//                 });
//             }
//         } else {
//             if (prevOwner) {
//                 await Registrant.findByIdAndUpdate(prevOwner._id, {
//                     $inc: { walletBalance: prevPrice }
//                 });
//             }
//             if (hasNextCharge && nextOwner) {
//                 await Registrant.findByIdAndUpdate(nextOwner._id, {
//                     $inc: { walletBalance: -nextSoldPrice }
//                 });
//             }
//         }

//         const isLiveStatus = ['bidding', 'sold', 'unsold'].includes(nextStatus.toLowerCase());
//         const now = new Date();

//         const updatePayload = {
//             ...req.body,
//             auctionStatus: nextStatus,
//             soldPrice: nextIsSold ? nextSoldPrice : 0,
//             assignedTeam: nextIsSold
//                 ? nextTeam
//                 : (nextIsUnsold ? '' : (req.body.assignedTeam !== undefined ? nextTeam : targetPlayer.assignedTeam)),
//             soldAt: nextIsSold ? now : null,
//             statusChangedAt: isLiveStatus ? now : null
//         };

//         // Prevent accidentally overwriting walletBalance if a Team Owner ('Both') is being auctioned
//         delete updatePayload.walletBalance;

//         const updated = await Registrant.findByIdAndUpdate(req.params.id, updatePayload, { returnDocument: 'after' });
//         res.json({ success: true, updated, message: 'Auction details saved successfully!' });
//     } catch (err) {
//         console.error("Auction update error:", err);
//         res.status(500).json({ error: err.message || 'Failed to update record.' });
//     }
// });
/// change on 22-11-26 
// app.put('/api/admin/registrant/:id', verifyAdminJwt, async (req, res) => {
//     try {
//         const { assignedTeam, soldPrice } = req.body;
        
//         // Find the player being updated first to check previous assignment
//         const targetPlayer = await Registrant.findById(req.params.id);
//         if (!targetPlayer) {
//             return res.status(404).json({ error: 'Registrant not found.' });
//         }

//         // If a player is newly sold or their sold price/team changed, handle wallet deduction for the owner
//         const finalSoldPrice = Number(soldPrice) || 0;
//         const finalTeam = assignedTeam ? assignedTeam.trim() : '';

//         if (finalTeam && finalSoldPrice > 0 && targetPlayer.assignedTeam !== finalTeam) {
//             // Find the owner of this team (Role must be Team Owner or Both, and teamName matches case-insensitively)
//             const teamOwner = await Registrant.findOne({
//                 role: { $in: ['Team Owner', 'Both'] },
//                 teamName: { $regex: new RegExp(`^${finalTeam}$`, 'i') }
//             });

//             if (teamOwner) {
//                 const currentBalance = teamOwner.walletBalance ? (typeof teamOwner.walletBalance.toNumber === 'function' ? teamOwner.walletBalance.toNumber() : Number(teamOwner.walletBalance)) : 0;

//                 if (currentBalance < finalSoldPrice) {
//                     return res.status(400).json({ error: `Insufficient wallet balance for team owner "${teamOwner.fullName}" (${finalTeam}). Available: ₹${currentBalance}, Required: ₹${finalSoldPrice}` });
//                 }

//                 // Deduct from owner wallet and save
//                 teamOwner.walletBalance = currentBalance - finalSoldPrice;
//                 await teamOwner.save();
//             }
//         }

//         // Perform the update
//         const updated = await Registrant.findByIdAndUpdate(req.params.id, req.body, { returnDocument: 'after' });
//         res.json({ success: true, updated, message: 'Auction details saved successfully!' });
//     } catch (err) {
//         console.error("Auction update error:", err);
//         res.status(500).json({ error: err.message || 'Failed to update record.' });
//     }
// });
// Delete Registrant
// app.delete('/api/admin/registrant/:id', verifyAdminJwt, async (req, res) => {
//     try {
//         await Registrant.findByIdAndDelete(req.params.id);
//         res.json({ success: true, message: 'Registrant record deleted.' });
//     } catch (err) {
//         res.status(500).json({ error: 'Failed to delete record.' });
//     }
// });

// Update Registrant (Approval Status / Auction Prices & Wallet Deduction)
// Delete Registrant & Refund Team Owner's Wallet Balance

///// new logic for auction and wallet refund on delete ///
const normalizeTeamName = (val) => {
    const trimmed = String(val || '').trim();
    return trimmed.toLowerCase() === 'none' ? '' : trimmed;
};

const MIN_TEAM_SIZE = 14;
const MIN_PLAYER_BASE_PRICE = 300;

app.put('/api/admin/registrant/:id', verifyAdminJwt, async (req, res) => {
    if (!mongoose.Types.ObjectId.isValid(req.params.id)) {
        return res.status(400).json({ error: 'Invalid registrant ID.' });
    }
    const session = await mongoose.startSession();
    let updated;
    try {
        await session.withTransaction(async () => {
        const targetPlayer = await Registrant.findById(req.params.id).session(session);
        if (!targetPlayer) throw Object.assign(new Error('Registrant not found.'), { status: 404 });

        const nextStatus = req.body.auctionStatus !== undefined
            ? String(req.body.auctionStatus).trim()
            : String(targetPlayer.auctionStatus || '').trim();

        const validStatuses = ['Bidding', 'Sold', 'Unsold'];
        if (!validStatuses.includes(nextStatus)) {
            throw Object.assign(new Error('Auction status must be Bidding, Sold, or Unsold.'), { status: 400 });
        }
        const rawSoldPrice = req.body.soldPrice !== undefined ? Number(req.body.soldPrice) : toNum(targetPlayer.soldPrice);
        if (!Number.isFinite(rawSoldPrice) || rawSoldPrice < 0) {
            throw Object.assign(new Error('Sold price must be a non-negative number.'), { status: 400 });
        }
        const nextSoldPrice = rawSoldPrice;

        const nextTeam = req.body.assignedTeam !== undefined
            ? normalizeTeamName(req.body.assignedTeam)
            : normalizeTeamName(targetPlayer.assignedTeam);

        // Case-insensitive status and previous charge checks
        const prevWasSold = String(targetPlayer.auctionStatus || '').trim().toLowerCase() === 'sold';
        const prevTeam = normalizeTeamName(targetPlayer.assignedTeam);
        const prevPrice = Math.max(0, toNum(targetPlayer.soldPrice));
        const hasPrevCharge = prevWasSold && Boolean(prevTeam) && prevPrice > 0;

        const nextLower = nextStatus.toLowerCase();
        const nextIsSold = nextLower === 'sold';
        const nextIsBidding = nextLower === 'bidding';
        const nextIsUnsold = nextLower === 'unsold';
        const hasNextCharge = nextIsSold && Boolean(nextTeam) && nextSoldPrice > 0;
        const shouldCheckReserve = (nextIsSold || nextIsBidding) && Boolean(nextTeam) && nextSoldPrice > 0;

        if (nextIsSold && (!nextTeam || nextSoldPrice <= 0)) {
            throw Object.assign(new Error('A sold player must have a team and a positive sold price.'), { status: 400 });
        }

        const prevOwner = hasPrevCharge ? await findTeamOwnerByName(prevTeam, session) : null;
        const nextOwner = (hasNextCharge || shouldCheckReserve)
            ? await findTeamOwnerByName(nextTeam, session)
            : null;

        // Alert if player is marked Sold/Bidding with a team & price but no matching Team Owner exists
        if ((hasNextCharge || shouldCheckReserve) && !nextOwner) {
            throw Object.assign(new Error(`Team owner not found for team "${nextTeam}". Check that the team name matches the Team Owner's record.`), { status: 400 });
        }

        const sameOwner =
            prevOwner &&
            nextOwner &&
            prevOwner._id.toString() === nextOwner._id.toString();

        // Validate wallet balance + minimum 15-player reserve BEFORE mutating any wallet
        if (shouldCheckReserve && nextOwner) {
            let availableForNext = toNum(nextOwner.walletBalance);
            if (sameOwner) {
                availableForNext += prevPrice;
            }

            // Count players already sold to this team (excluding the current player being updated)
            const escapedTeam = nextTeam.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
            const currentSoldCount = await Registrant.countDocuments({
                _id: { $ne: targetPlayer._id },
                auctionStatus: { $regex: /^sold$/i },
                assignedTeam: { $regex: new RegExp(`^\\s*${escapedTeam}\\s*$`, 'i') }
            }).session(session);

            const remainingSlotsNeeded = Math.max(0, MIN_TEAM_SIZE - (currentSoldCount + 1));
            const reservedForRemaining = remainingSlotsNeeded * MIN_PLAYER_BASE_PRICE;
            const maxAllowedBid = Math.max(0, availableForNext - reservedForRemaining);

            if (availableForNext < nextSoldPrice) {
                throw Object.assign(new Error(`Insufficient wallet balance for team "${nextTeam}" (${nextOwner.fullName}). Available: ₹${availableForNext}, Required: ₹${nextSoldPrice}.`), { status: 400 });
            }

            if (nextSoldPrice > maxAllowedBid) {
                throw Object.assign(new Error(`Bid blocked for "${nextTeam}". Team has ${currentSoldCount} player(s) and must keep ₹${reservedForRemaining} reserved for ${remainingSlotsNeeded} remaining player(s) (₹${MIN_PLAYER_BASE_PRICE} each to reach ${MIN_TEAM_SIZE}). Available: ₹${availableForNext}, Max allowed bid: ₹${maxAllowedBid}, Attempted: ₹${nextSoldPrice}.`), { status: 400 });
            }
        }

        // Apply wallet adjustments atomically only on Sold transitions/updates/refunds
        if (sameOwner) {
            const netDelta = nextSoldPrice - prevPrice;
            if (netDelta !== 0) {
                const walletUpdate = await Registrant.findOneAndUpdate(
                    { _id: nextOwner._id, walletBalance: { $gte: netDelta } },
                    {
                    $inc: { walletBalance: -netDelta }
                    },
                    { returnDocument: 'after', session }
                );
                if (!walletUpdate) throw Object.assign(new Error('Team wallet changed while saving the bid. Please retry.'), { status: 409 });
            }
        } else {
            if (prevOwner) {
                await Registrant.findByIdAndUpdate(prevOwner._id, {
                    $inc: { walletBalance: prevPrice }
                }, { session });
            }
            if (hasNextCharge && nextOwner) {
                const walletUpdate = await Registrant.findOneAndUpdate(
                    { _id: nextOwner._id, walletBalance: { $gte: nextSoldPrice } },
                    { $inc: { walletBalance: -nextSoldPrice } },
                    { returnDocument: 'after', session }
                );
                if (!walletUpdate) throw Object.assign(new Error('Team wallet changed while saving the bid. Please retry.'), { status: 409 });
            }
        }

        const isLiveStatus = ['bidding', 'sold', 'unsold'].includes(nextLower);
        const now = new Date();

        const finalSoldPrice = nextIsSold
            ? nextSoldPrice
            : (nextIsBidding ? nextSoldPrice : 0);

        const finalAssignedTeam = nextIsSold
            ? nextTeam
            : (nextIsUnsold ? '' : nextTeam);

        const updatePayload = {
            auctionStatus: nextStatus,
            soldPrice: finalSoldPrice,
            assignedTeam: finalAssignedTeam,
            soldAt: nextIsSold ? now : null,
            statusChangedAt: isLiveStatus ? now : targetPlayer.statusChangedAt
        };
        if (req.body.status !== undefined) {
            if (!['Pending', 'Approved', 'Rejected'].includes(req.body.status)) {
                throw Object.assign(new Error('Registration status is invalid.'), { status: 400 });
            }
            updatePayload.status = req.body.status;
        }
        if (req.body.paymentVerified !== undefined) {
            updatePayload.paymentVerified = Boolean(req.body.paymentVerified);
        }
        if (req.body.basePrice !== undefined) {
            const basePrice = Number(req.body.basePrice);
            if (!Number.isFinite(basePrice) || basePrice < 0) {
                throw Object.assign(new Error('Base price must be a non-negative number.'), { status: 400 });
            }
            updatePayload.basePrice = basePrice;
        }
        if (req.body.teamDesignation !== undefined) {
            updatePayload.teamDesignation = String(req.body.teamDesignation).trim();
        }
        updated = await Registrant.findByIdAndUpdate(req.params.id, updatePayload, {
            returnDocument: 'after',
            runValidators: true,
            session
        }).select('-password');
        });
        await pushLiveAuctionUpdate();
        res.json({ success: true, updated, message: 'Auction details saved successfully!' });
    } catch (err) {
        console.error("Auction update error:", err);
        res.status(err.status || 500).json({ error: err.message || 'Failed to update record.' });
    } finally {
        await session.endSession();
    }
});

app.delete('/api/admin/registrant/:id', verifyAdminJwt, async (req, res) => {
    if (!mongoose.Types.ObjectId.isValid(req.params.id)) {
        return res.status(400).json({ error: 'Invalid registrant ID.' });
    }
    const session = await mongoose.startSession();
    try {
        await session.withTransaction(async () => {
        const registrant = await Registrant.findById(req.params.id).session(session);
        if (!registrant) throw Object.assign(new Error('Registrant not found.'), { status: 404 });

        // Scenario 1: Deleting a Player -> Refund sold price to team owner's wallet
        if (registrant.role === 'Player' || registrant.role === 'Both') {
            const soldPrice = Number(registrant.soldPrice) || 0;
            const assignedTeam = registrant.assignedTeam ? registrant.assignedTeam.trim() : '';

            if (assignedTeam && soldPrice > 0) {
                const escapedTeam = escapeRegex(assignedTeam);
                const teamOwner = await Registrant.findOne({
                    role: { $in: ['Team Owner', 'Both'] },
                    teamName: { $regex: new RegExp(`^\\s*${escapedTeam}\\s*$`, 'i') }
                }).session(session);

                if (teamOwner) {
                    const currentBalance = toNum(teamOwner.walletBalance);
                    await Registrant.findByIdAndUpdate(teamOwner._id, {
                        $set: { walletBalance: Math.min(20000, currentBalance + soldPrice) }
                    }, { session });
                }
            }
        }

        // Scenario 2: Deleting a Team Owner -> Reset all players assigned to this team
        if ((registrant.role === 'Team Owner' || registrant.role === 'Both') && registrant.teamName) {
            const teamName = registrant.teamName.trim();
            if (teamName) {
                const escapedTeam = escapeRegex(teamName);
                await Registrant.updateMany(
                    { assignedTeam: { $regex: new RegExp(`^\\s*${escapedTeam}\\s*$`, 'i') } },
                    {
                        $set: {
                            assignedTeam: '',
                            soldPrice: 0,
                            auctionStatus: 'Unsold',
                            teamDesignation: ''
                        }
                    },
                    { session }
                );
            }
        }

        await Registrant.findByIdAndDelete(req.params.id, { session });
        });

        await pushLiveAuctionUpdate();
        res.json({ success: true, message: 'Registrant deleted and related records updated successfully.' });
    } catch (err) {
        console.error("Delete error:", err);
        res.status(err.status || 500).json({ error: err.message || 'Failed to delete record.' });
    } finally {
        await session.endSession();
    }
});
// Manage Notices CRUD
app.post('/api/admin/notices', verifyAdminJwt, async (req, res) => {
    const notice = new Notice(req.body);
    await notice.save();
    res.status(201).json({ success: true, notice });
});

app.delete('/api/admin/notices/:id', verifyAdminJwt, async (req, res) => {
    await Notice.findByIdAndDelete(req.params.id);
    res.json({ success: true, message: 'Notice deleted.' });
});

// Manage Matches CRUD
function cleanMatchPlayer(player) {
    if (!player || typeof player !== 'object') return null;
    const name = String(player.name || '').trim().slice(0, 80);
    const id = String(player.id || '').trim().slice(0, 80);
    if (!name || !id) return null;
    return { id, name, playerId: String(player.playerId || '').trim().slice(0, 40) };
}

function getInningsSummary(innings) {
    const batters = new Map((innings.battingPlayers || []).map(player => [player.id, {
        id: player.id, name: player.name, runs: 0, balls: 0, fours: 0, sixes: 0, out: false, dismissal: ''
    }]));
    const bowlers = new Map((innings.bowlingPlayers || []).map(player => [player.id, {
        id: player.id, name: player.name, balls: 0, runs: 0, wickets: 0, wides: 0, noBalls: 0
    }]));
    const extras = { wides: 0, noBalls: 0, byes: 0, legByes: 0, penalty: 0 };
    let runs = 0;
    let wickets = 0;
    let legalBalls = 0;
    const fallOfWickets = [];
    const deliveries = Array.isArray(innings.deliveries) ? innings.deliveries : [];

    for (const delivery of deliveries) {
        const batterId = delivery.strikerId;
        if (!batters.has(batterId)) {
            batters.set(batterId, {
                id: batterId,
                name: delivery.strikerName,
                runs: 0,
                balls: 0,
                fours: 0,
                sixes: 0,
                out: false,
                dismissal: ''
            });
        }
        const batter = batters.get(batterId);
        const batterRuns = Number(delivery.batterRuns) || 0;
        const extraRuns = Number(delivery.extrasRuns) || 0;
        const totalRuns = batterRuns + extraRuns;
        runs += totalRuns;
        batter.runs += batterRuns;
        if (delivery.extrasType !== 'wide') batter.balls += 1;
        if (batterRuns === 4) batter.fours += 1;
        if (batterRuns === 6) batter.sixes += 1;

        if (delivery.extrasType === 'wide') extras.wides += extraRuns;
        if (delivery.extrasType === 'no-ball') extras.noBalls += extraRuns;
        if (delivery.extrasType === 'bye') extras.byes += extraRuns;
        if (delivery.extrasType === 'leg-bye') extras.legByes += extraRuns;

        const bowlerId = delivery.bowlerId;
        if (!bowlers.has(bowlerId)) {
            bowlers.set(bowlerId, {
                id: bowlerId,
                name: delivery.bowlerName,
                balls: 0,
                runs: 0,
                wickets: 0,
                wides: 0,
                noBalls: 0
            });
        }
        const bowler = bowlers.get(bowlerId);
        if (delivery.legalBall) bowler.balls += 1;
        const bowlerConcededExtras = ['bye', 'leg-bye'].includes(delivery.extrasType) ? 0 : extraRuns;
        bowler.runs += batterRuns + bowlerConcededExtras;
        if (delivery.extrasType === 'wide') bowler.wides += extraRuns;
        if (delivery.extrasType === 'no-ball') bowler.noBalls += extraRuns;

        if (delivery.wicketType) {
            const outBatter = batters.get(delivery.playerOutId);
            if (outBatter) {
                outBatter.out = delivery.wicketType.toLowerCase() !== 'retired hurt';
                outBatter.dismissal = delivery.wicketType;
            }
            if (delivery.wicketType.toLowerCase() !== 'retired hurt') {
                wickets += 1;
                if (!['run out', 'retired out', 'obstructing the field'].includes(delivery.wicketType.toLowerCase())) {
                    bowler.wickets += 1;
                }
                fallOfWickets.push({
                    score: runs,
                    wickets,
                    player: delivery.playerOutName,
                    over: `${delivery.overNumber}.${delivery.ballNumber}`
                });
            }
        }
        if (delivery.legalBall) legalBalls += 1;
    }

    const legalInCurrentOver = legalBalls % 6;
    const currentOverNumber = Math.floor(legalBalls / 6) + 1;
    const currentOver = deliveries
        .filter(delivery => delivery.overNumber === currentOverNumber)
        .map(delivery => delivery.display);
    const totalOvers = Math.floor(legalBalls / 6);
    const overs = `${totalOvers}.${legalInCurrentOver}`;

    return {
        runs,
        wickets,
        legalBalls,
        overs,
        runRate: legalBalls ? Number((runs / (legalBalls / 6)).toFixed(2)) : 0,
        extras,
        batters: [...batters.values()],
        bowlers: [...bowlers.values()],
        currentOver,
        fallOfWickets,
        deliveries: deliveries.map(({ stateBefore, ...delivery }) => delivery)
    };
}

function toPublicMatchScore(match) {
    const innings = (match.liveScore?.innings || []).map((item, index) => ({
        number: index + 1,
        battingTeam: item.battingTeam,
        bowlingTeam: item.bowlingTeam,
        striker: item.striker || null,
        nonStriker: item.nonStriker || null,
        bowler: item.bowler || null,
        startedAt: item.startedAt,
        completed: Boolean(item.completedAt),
        score: getInningsSummary(item)
    }));
    const first = innings[0];
    const second = innings[1];
    const target = first ? first.score.runs + 1 : null;
    let chase = null;
    if (second && target !== null) {
        const runsNeeded = Math.max(0, target - second.score.runs);
        const ballsRemaining = Math.max(0, (Number(match.oversPerInnings) || 20) * 6 - second.score.legalBalls);
        const wicketsRemaining = Math.max(0, 10 - second.score.wickets);
        chase = {
            target,
            runsNeeded,
            ballsRemaining,
            wicketsRemaining,
            requiredRunRate: ballsRemaining ? Number((runsNeeded / (ballsRemaining / 6)).toFixed(2)) : 0
        };
    }
    return {
        id: String(match._id),
        teamA: match.teamA,
        teamB: match.teamB,
        venue: match.venue,
        matchDate: match.matchDate,
        status: match.status,
        result: match.result,
        oversPerInnings: Number(match.oversPerInnings) || 20,
        tossWinner: match.tossWinner || '',
        tossDecision: match.tossDecision || '',
        revision: Number(match.scoreRevision) || 0,
        updatedAt: match.liveScore?.updatedAt || null,
        innings,
        currentInnings: innings.find(item => !item.completed) || innings[innings.length - 1] || null,
        chase
    };
}

const liveMatchClients = new Map();

function broadcastLiveMatchUpdate(matchScore) {
    const clients = liveMatchClients.get(matchScore.id);
    if (!clients) return;
    const message = `data: ${JSON.stringify(matchScore)}\n\n`;
    for (const client of clients) {
        try {
            client.write(message);
        } catch {
            clients.delete(client);
        }
    }
}

async function persistLiveMatch(match, nextLiveScore, status = match.status, result = match.result) {
    nextLiveScore.updatedAt = new Date();
    const updated = await Match.findOneAndUpdate(
        {
            _id: match._id,
            $or: [
                { scoreRevision: match.scoreRevision || 0 },
                { scoreRevision: { $exists: false } }
            ]
        },
        {
            $set: { liveScore: nextLiveScore, status, result },
            $inc: { scoreRevision: 1 }
        },
        { returnDocument: 'after', runValidators: true }
    );
    if (!updated) {
        const conflict = new Error('This score changed in another scorer session. Refresh the match and try again.');
        conflict.status = 409;
        throw conflict;
    }
    const payload = toPublicMatchScore(updated);
    broadcastLiveMatchUpdate(payload);
    return payload;
}

app.get('/api/admin/matches', verifyAdminJwt, async (req, res) => {
    try {
        const matches = await Match.find().sort({ matchDate: -1, _id: -1 }).lean();
        res.set('Cache-Control', 'private, no-store');
        res.json({ matches: matches.map(match => toPublicMatchScore(match)) });
    } catch (err) {
        console.error('Admin matches fetch error:', err);
        res.status(500).json({ error: 'Could not load matches.' });
    }
});

app.get('/api/admin/matches/:id/scoring-players', verifyAdminJwt, async (req, res) => {
    if (!mongoose.Types.ObjectId.isValid(req.params.id)) return res.status(400).json({ error: 'Invalid match ID.' });
    try {
        const match = await Match.findById(req.params.id).select('teamA teamB').lean();
        if (!match) return res.status(404).json({ error: 'Match not found.' });
        const players = await Registrant.find({
            status: 'Approved',
            role: { $in: ['Player', 'Both'] }
        })
            .select('playerId fullName role assignedTeam teamName photoUrl')
            .sort({ fullName: 1 })
            .lean();
        const teamPlayers = teamName => players
            .filter(player => String(player.assignedTeam || '').trim().toLowerCase() === teamName.toLowerCase())
            .map(player => ({
                id: String(player._id),
                playerId: player.playerId || '',
                name: player.fullName,
                photoUrl: player.photoUrl || '',
                team: teamName
            }));
        res.set('Cache-Control', 'private, no-store');
        res.json({
            teamA: match.teamA,
            teamB: match.teamB,
            playersA: teamPlayers(match.teamA),
            playersB: teamPlayers(match.teamB)
        });
    } catch (err) {
        console.error('Scoring roster fetch error:', err);
        res.status(500).json({ error: 'Could not load player roster.' });
    }
});

app.get('/api/admin/matches/:id/score', verifyAdminJwt, async (req, res) => {
    if (!mongoose.Types.ObjectId.isValid(req.params.id)) return res.status(400).json({ error: 'Invalid match ID.' });
    try {
        const match = await Match.findById(req.params.id).lean();
        if (!match) return res.status(404).json({ error: 'Match not found.' });
        res.set('Cache-Control', 'private, no-store');
        res.json(toPublicMatchScore(match));
    } catch (err) {
        console.error('Admin match score fetch error:', err);
        res.status(500).json({ error: 'Could not load match score.' });
    }
});

app.get('/api/public/matches', async (req, res) => {
    try {
        const matches = await Match.find().sort({ status: 1, matchDate: -1 }).lean();
        res.set('Cache-Control', 'no-store');
        res.json({ matches: matches.map(match => toPublicMatchScore(match)) });
    } catch (err) {
        console.error('Public matches fetch error:', err);
        res.status(500).json({ error: 'Could not load match scores.' });
    }
});

app.get('/api/public/matches/:id/score', async (req, res) => {
    if (!mongoose.Types.ObjectId.isValid(req.params.id)) return res.status(400).json({ error: 'Invalid match ID.' });
    try {
        const match = await Match.findById(req.params.id).lean();
        if (!match) return res.status(404).json({ error: 'Match not found.' });
        res.set('Cache-Control', 'no-store');
        res.json(toPublicMatchScore(match));
    } catch (err) {
        console.error('Public match score fetch error:', err);
        res.status(500).json({ error: 'Could not load match score.' });
    }
});

app.get('/api/public/matches/:id/stream', async (req, res) => {
    if (!mongoose.Types.ObjectId.isValid(req.params.id)) return res.status(400).end();
    try {
        const match = await Match.findById(req.params.id).lean();
        if (!match) return res.status(404).end();
        res.setHeader('Content-Type', 'text/event-stream');
        res.setHeader('Cache-Control', 'no-cache, no-transform');
        res.setHeader('Connection', 'keep-alive');
        res.setHeader('X-Accel-Buffering', 'no');
        res.flushHeaders?.();
        const matchId = String(match._id);
        if (!liveMatchClients.has(matchId)) liveMatchClients.set(matchId, new Set());
        const clients = liveMatchClients.get(matchId);
        clients.add(res);
        res.write(`data: ${JSON.stringify(toPublicMatchScore(match))}\n\n`);
        const keepAlive = setInterval(() => res.write(': ping\n\n'), 20000);
        req.on('close', () => {
            clearInterval(keepAlive);
            clients.delete(res);
            if (!clients.size) liveMatchClients.delete(matchId);
        });
    } catch (err) {
        console.error('Live match stream setup failed:', err);
        if (!res.headersSent) res.status(500).end();
    }
});

app.post('/api/admin/matches', verifyAdminJwt, async (req, res) => {
    try {
        const oversPerInnings = Number(req.body.oversPerInnings) || 20;
        if (
            !String(req.body.teamA || '').trim() ||
            !String(req.body.teamB || '').trim() ||
            String(req.body.teamA).trim().toLowerCase() === String(req.body.teamB).trim().toLowerCase()
        ) {
            return res.status(400).json({ error: 'Select two different teams for the match.' });
        }
        if (!Number.isInteger(oversPerInnings) || oversPerInnings < 1 || oversPerInnings > 50) {
            return res.status(400).json({ error: 'Overs per innings must be a whole number between 1 and 50.' });
        }
        const match = new Match({
            teamA: String(req.body.teamA || '').trim(),
            teamB: String(req.body.teamB || '').trim(),
            venue: String(req.body.venue || '').trim(),
            matchDate: req.body.matchDate,
            oversPerInnings,
            status: 'Scheduled'
        });
        await match.save();
        res.status(201).json({ success: true, match });
    } catch (err) {
        res.status(400).json({ error: err.message || 'Failed to schedule match.' });
    }
});

app.put('/api/admin/matches/:id/score-settings', verifyAdminJwt, async (req, res) => {
    if (!mongoose.Types.ObjectId.isValid(req.params.id)) return res.status(400).json({ error: 'Invalid match ID.' });
    const overs = Number(req.body.oversPerInnings);
    const tossWinner = String(req.body.tossWinner || '').trim();
    const tossDecision = String(req.body.tossDecision || '').trim();
    try {
        const match = await Match.findById(req.params.id);
        if (!match) return res.status(404).json({ error: 'Match not found.' });
        if (!Number.isInteger(overs) || overs < 1 || overs > 50) {
            return res.status(400).json({ error: 'Overs per innings must be a whole number between 1 and 50.' });
        }
        if (match.liveScore?.innings?.length && (
            overs !== (Number(match.oversPerInnings) || 20) ||
            tossWinner !== (match.tossWinner || '') ||
            tossDecision !== (match.tossDecision || '')
        )) {
            return res.status(409).json({ error: 'Overs and toss settings are locked after an innings starts.' });
        }
        if (tossWinner && ![match.teamA, match.teamB].includes(tossWinner)) {
            return res.status(400).json({ error: 'Toss winner must be one of the match teams.' });
        }
        if (tossDecision && !['bat', 'bowl'].includes(tossDecision)) {
            return res.status(400).json({ error: 'Toss decision must be bat or bowl.' });
        }
        match.oversPerInnings = overs;
        match.tossWinner = tossWinner;
        match.tossDecision = tossDecision;
        await match.save();
        res.json({ success: true, match: toPublicMatchScore(match) });
    } catch (err) {
        console.error('Score settings update failed:', err);
        res.status(500).json({ error: 'Could not save score settings.' });
    }
});

app.post('/api/admin/matches/:id/score/start-innings', verifyAdminJwt, async (req, res) => {
    if (!mongoose.Types.ObjectId.isValid(req.params.id)) return res.status(400).json({ error: 'Invalid match ID.' });
    try {
        const match = await Match.findById(req.params.id);
        if (!match) return res.status(404).json({ error: 'Match not found.' });
        if (match.status === 'Completed') return res.status(409).json({ error: 'This match is already completed.' });
        const score = match.liveScore ? structuredClone(match.liveScore) : { innings: [] };
        const previous = score.innings[score.innings.length - 1];
        if (previous && !previous.completedAt) {
            return res.status(409).json({ error: 'Complete the current innings before starting the next one.' });
        }
        if (score.innings.length >= 2) return res.status(409).json({ error: 'Both innings have already been started.' });

        const battingTeam = String(req.body.battingTeam || '').trim();
        const bowlingTeam = battingTeam === match.teamA ? match.teamB : battingTeam === match.teamB ? match.teamA : '';
        if (!bowlingTeam) return res.status(400).json({ error: 'Select one of the scheduled teams to bat.' });
        if (score.innings.length === 1 && battingTeam === score.innings[0].battingTeam) {
            return res.status(400).json({ error: 'The other team must bat in the second innings.' });
        }
        const striker = cleanMatchPlayer(req.body.striker);
        const nonStriker = cleanMatchPlayer(req.body.nonStriker);
        const bowler = cleanMatchPlayer(req.body.bowler);
        if (!striker || !nonStriker || !bowler) {
            return res.status(400).json({ error: 'Choose or enter both opening batters and an opening bowler.' });
        }
        if (striker.id === nonStriker.id) return res.status(400).json({ error: 'Opening batters must be different players.' });
        score.innings.push({
            battingTeam,
            bowlingTeam,
            startedAt: new Date(),
            completedAt: null,
            striker,
            nonStriker,
            bowler,
            battingPlayers: [striker, nonStriker],
            bowlingPlayers: [bowler],
            deliveries: []
        });
        const payload = await persistLiveMatch(match, score, 'Live', 'TBD');
        res.status(201).json({ success: true, match: payload });
    } catch (err) {
        console.error('Start innings failed:', err);
        res.status(err.status || 500).json({ error: err.message || 'Could not start innings.' });
    }
});

app.put('/api/admin/matches/:id/score/active-players', verifyAdminJwt, async (req, res) => {
    if (!mongoose.Types.ObjectId.isValid(req.params.id)) return res.status(400).json({ error: 'Invalid match ID.' });
    try {
        const match = await Match.findById(req.params.id);
        if (!match?.liveScore?.innings?.length) return res.status(409).json({ error: 'Start an innings before changing active players.' });
        const score = structuredClone(match.liveScore);
        const innings = score.innings[score.innings.length - 1];
        if (innings.completedAt) return res.status(409).json({ error: 'The current innings is complete.' });
        const striker = cleanMatchPlayer(req.body.striker);
        const nonStriker = cleanMatchPlayer(req.body.nonStriker);
        const bowler = cleanMatchPlayer(req.body.bowler);
        if (!striker || !nonStriker || !bowler) return res.status(400).json({ error: 'Choose both active batters and the current bowler.' });
        if (striker.id === nonStriker.id) return res.status(400).json({ error: 'The active batters must be different players.' });
        const summary = getInningsSummary(innings);
        for (const player of [striker, nonStriker]) {
            const dismissal = summary.batters.find(batter => batter.id === player.id);
            if (dismissal?.out && dismissal.dismissal.toLowerCase() !== 'retired hurt') {
                return res.status(400).json({ error: `${player.name} has already been dismissed in this innings.` });
            }
        }
        const bowlingLimit = Math.ceil((Number(match.oversPerInnings) || 20) / 5) * 6;
        const bowlerFigures = summary.bowlers.find(item => item.id === bowler.id);
        if ((bowlerFigures?.balls || 0) >= bowlingLimit) {
            return res.status(400).json({ error: `${bowler.name} has reached the maximum overs allowed.` });
        }
        if (summary.legalBalls > 0 && summary.legalBalls % 6 === 0) {
            const previousLegalBall = [...innings.deliveries].reverse().find(delivery => delivery.legalBall);
            if (previousLegalBall?.bowlerId === bowler.id) {
                return res.status(400).json({ error: 'A bowler cannot bowl consecutive overs.' });
            }
        }
        innings.striker = striker;
        innings.nonStriker = nonStriker;
        innings.bowler = bowler;
        for (const player of [striker, nonStriker]) {
            if (!innings.battingPlayers.some(existing => existing.id === player.id)) innings.battingPlayers.push(player);
        }
        if (!innings.bowlingPlayers.some(existing => existing.id === bowler.id)) innings.bowlingPlayers.push(bowler);
        const payload = await persistLiveMatch(match, score);
        res.json({ success: true, match: payload });
    } catch (err) {
        console.error('Active player update failed:', err);
        res.status(err.status || 500).json({ error: err.message || 'Could not update active players.' });
    }
});

app.post('/api/admin/matches/:id/score/deliveries', verifyAdminJwt, async (req, res) => {
    if (!mongoose.Types.ObjectId.isValid(req.params.id)) return res.status(400).json({ error: 'Invalid match ID.' });
    try {
        const match = await Match.findById(req.params.id);
        if (!match?.liveScore?.innings?.length) return res.status(409).json({ error: 'Start an innings before recording a delivery.' });
        const score = structuredClone(match.liveScore);
        const innings = score.innings[score.innings.length - 1];
        if (innings.completedAt) return res.status(409).json({ error: 'The current innings is complete.' });
        const striker = innings.striker;
        const nonStriker = innings.nonStriker;
        const bowler = innings.bowler;
        if (!striker || !nonStriker || !bowler) return res.status(409).json({ error: 'Set both active batters and the bowler before scoring.' });
        const batterRuns = Number(req.body.batterRuns);
        const extrasType = String(req.body.extrasType || '').trim().toLowerCase();
        const extrasRuns = Number(req.body.extrasRuns || 0);
        const wicketType = String(req.body.wicketType || '').trim();
        const playerOutId = String(req.body.playerOutId || striker.id);
        const allowedExtras = ['', 'wide', 'no-ball', 'bye', 'leg-bye'];
        const allowedWickets = ['', 'bowled', 'caught', 'lbw', 'run out', 'stumped', 'hit wicket', 'retired hurt', 'retired out', 'obstructing the field'];
        if (!Number.isInteger(batterRuns) || batterRuns < 0 || batterRuns > 36) {
            return res.status(400).json({ error: 'Batter runs must be a whole number from 0 to 36.' });
        }
        if (!allowedExtras.includes(extrasType) || !Number.isInteger(extrasRuns) || extrasRuns < 0 || extrasRuns > 36) {
            return res.status(400).json({ error: 'Invalid extras type or extras amount.' });
        }
        if ((extrasType === 'wide' || extrasType === 'no-ball') && extrasRuns < 1) {
            return res.status(400).json({ error: 'A wide or no-ball must include at least one penalty run.' });
        }
        if (!extrasType && extrasRuns !== 0) {
            return res.status(400).json({ error: 'Choose an extras type before adding extra runs.' });
        }
        if (['wide', 'bye', 'leg-bye'].includes(extrasType) && batterRuns !== 0) {
            return res.status(400).json({ error: 'Runs from wides, byes, and leg byes cannot be credited to the batter.' });
        }
        if (!allowedWickets.includes(wicketType.toLowerCase())) {
            return res.status(400).json({ error: 'Select a valid dismissal type.' });
        }
        if (extrasType === 'no-ball' && ['bowled', 'caught', 'lbw', 'stumped', 'hit wicket'].includes(wicketType.toLowerCase())) {
            return res.status(400).json({ error: 'That dismissal is not valid from a no-ball.' });
        }
        if (wicketType && ![striker.id, nonStriker.id].includes(playerOutId)) {
            return res.status(400).json({ error: 'The dismissed player must be one of the active batters.' });
        }
        const legalBall = !['wide', 'no-ball'].includes(extrasType);
        const totalRuns = batterRuns + extrasRuns;
        const legalBallsBefore = getInningsSummary(innings).legalBalls;
        if (legalBallsBefore >= (Number(match.oversPerInnings) || 20) * 6) {
            return res.status(409).json({ error: 'The innings has reached its over limit.' });
        }
        const display = wicketType && wicketType.toLowerCase() !== 'retired hurt'
            ? 'W'
            : wicketType
                ? 'RH'
            : extrasType === 'wide'
                ? `${totalRuns}Wd`
                : extrasType === 'no-ball'
                    ? `${totalRuns}Nb`
                    : extrasType === 'bye'
                        ? `${totalRuns}B`
                        : extrasType === 'leg-bye'
                            ? `${totalRuns}Lb`
                            : String(totalRuns);
        const stateBefore = {
            striker: structuredClone(striker),
            nonStriker: structuredClone(nonStriker),
            bowler: structuredClone(bowler)
        };
        innings.deliveries.push({
            strikerId: striker.id,
            strikerName: striker.name,
            bowlerId: bowler.id,
            bowlerName: bowler.name,
            batterRuns,
            extrasType,
            extrasRuns,
            totalRuns,
            legalBall,
            wicketType,
            playerOutId: wicketType ? playerOutId : '',
            playerOutName: wicketType ? (playerOutId === striker.id ? striker.name : nonStriker.name) : '',
            overNumber: Math.floor(legalBallsBefore / 6) + 1,
            ballNumber: legalBall ? legalBallsBefore % 6 + 1 : legalBallsBefore % 6,
            display,
            stateBefore
        });
        if (totalRuns % 2 === 1) {
            [innings.striker, innings.nonStriker] = [innings.nonStriker, innings.striker];
        }
        const legalBallsAfter = legalBallsBefore + (legalBall ? 1 : 0);
        if (legalBall && legalBallsAfter % 6 === 0) {
            [innings.striker, innings.nonStriker] = [innings.nonStriker, innings.striker];
            innings.bowler = null;
        }
        if (wicketType) {
            if (playerOutId === innings.striker.id) innings.striker = null;
            else innings.nonStriker = null;
        }
        const summary = getInningsSummary(innings);
        if (summary.wickets >= 10 || legalBallsAfter >= (Number(match.oversPerInnings) || 20) * 6) {
            innings.completedAt = new Date();
            innings.striker = null;
            innings.nonStriker = null;
            innings.bowler = null;
        }
        const payload = await persistLiveMatch(match, score);
        res.status(201).json({ success: true, match: payload, delivery: innings.deliveries[innings.deliveries.length - 1] });
    } catch (err) {
        console.error('Delivery recording failed:', err);
        res.status(err.status || 500).json({ error: err.message || 'Could not record delivery.' });
    }
});

app.post('/api/admin/matches/:id/score/undo', verifyAdminJwt, async (req, res) => {
    if (!mongoose.Types.ObjectId.isValid(req.params.id)) return res.status(400).json({ error: 'Invalid match ID.' });
    try {
        const match = await Match.findById(req.params.id);
        if (!match?.liveScore?.innings?.length) return res.status(409).json({ error: 'There is no delivery to undo.' });
        const score = structuredClone(match.liveScore);
        const innings = score.innings[score.innings.length - 1];
        const delivery = innings.deliveries.pop();
        if (!delivery) return res.status(409).json({ error: 'There is no delivery to undo.' });
        innings.striker = delivery.stateBefore.striker;
        innings.nonStriker = delivery.stateBefore.nonStriker;
        innings.bowler = delivery.stateBefore.bowler;
        innings.completedAt = null;
        const payload = await persistLiveMatch(match, score, 'Live', 'TBD');
        res.json({ success: true, match: payload });
    } catch (err) {
        console.error('Delivery undo failed:', err);
        res.status(err.status || 500).json({ error: err.message || 'Could not undo delivery.' });
    }
});

app.post('/api/admin/matches/:id/score/complete-innings', verifyAdminJwt, async (req, res) => {
    if (!mongoose.Types.ObjectId.isValid(req.params.id)) return res.status(400).json({ error: 'Invalid match ID.' });
    try {
        const match = await Match.findById(req.params.id);
        if (!match?.liveScore?.innings?.length) return res.status(409).json({ error: 'No innings has been started.' });
        const score = structuredClone(match.liveScore);
        const innings = score.innings[score.innings.length - 1];
        if (innings.completedAt) return res.status(409).json({ error: 'The innings is already complete.' });
        innings.completedAt = new Date();
        innings.striker = null;
        innings.nonStriker = null;
        innings.bowler = null;
        const payload = await persistLiveMatch(match, score);
        res.json({ success: true, match: payload });
    } catch (err) {
        console.error('Complete innings failed:', err);
        res.status(err.status || 500).json({ error: err.message || 'Could not complete innings.' });
    }
});

app.post('/api/admin/matches/:id/score/complete-match', verifyAdminJwt, async (req, res) => {
    if (!mongoose.Types.ObjectId.isValid(req.params.id)) return res.status(400).json({ error: 'Invalid match ID.' });
    try {
        const match = await Match.findById(req.params.id);
        if (!match) return res.status(404).json({ error: 'Match not found.' });
        if (!match.liveScore?.innings?.length) return res.status(409).json({ error: 'Score at least one innings before completing the match.' });
        const result = String(req.body.result || '').trim().slice(0, 200);
        if (!result) return res.status(400).json({ error: 'Enter the match result before completing it.' });
        const payload = await persistLiveMatch(match, structuredClone(match.liveScore), 'Completed', result);
        res.json({ success: true, match: payload });
    } catch (err) {
        console.error('Complete match failed:', err);
        res.status(err.status || 500).json({ error: err.message || 'Could not complete match.' });
    }
});

app.delete('/api/admin/matches/:id', verifyAdminJwt, async (req, res) => {
    await Match.findByIdAndDelete(req.params.id);
    res.json({ success: true, message: 'Match deleted.' });
});

// Manage Prizes CRUD
// app.post('/api/admin/prizes', verifyAdminJwt, async (req, res) => {
//     const prize = new Prize(req.body);
//     await prize.save();
//     res.status(201).json({ success: true, prize });
// });
// Admin API to create or update a prize (Protected)
app.post('/api/admin/prizes', verifyAdminJwt, async (req, res) => {
    try {
        const { id, title, amount, perks, order } = req.body;
        if (id) {
            await Prize.findByIdAndUpdate(id, { 
                title, 
                amount: Number(amount), 
                perks, 
                order: Number(order) || 0 
            });
            res.json({ message: 'Prize updated successfully!' });
        } else {
            const count = await Prize.countDocuments();
            await Prize.create({ 
                title, 
                amount: Number(amount), 
                perks, 
                order: Number(order) !== undefined ? Number(order) : count + 1 
            });
            res.json({ message: 'Prize added successfully!' });
        }
    } catch (err) {
        res.status(500).json({ error: 'Failed to save prize.' });
    }
});
app.post('/api/admin/prizes/move', verifyAdminJwt, async (req, res) => {
    try {
        const { id, direction } = req.body;
        const currentPrize = await Prize.findById(id);
        if (!currentPrize) return res.status(404).json({ error: 'Prize not found.' });

        const currentOrder = currentPrize.order || 0;
        let targetPrize;

        if (direction === 'up') {
            targetPrize = await Prize.findOne({ order: { $lt: currentOrder } }).sort({ order: -1 });
        } else {
            targetPrize = await Prize.findOne({ order: { $gt: currentOrder } }).sort({ order: 1 });
        }

        if (targetPrize) {
            const tempOrder = targetPrize.order;
            targetPrize.order = currentOrder;
            currentPrize.order = tempOrder;
            await targetPrize.save();
            await currentPrize.save();
        } else {
            currentPrize.order = direction === 'up' ? Math.max(0, currentOrder - 1) : currentOrder + 1;
            await currentPrize.save();
        }

        res.json({ message: 'Sequence updated successfully!' });
    } catch (err) {
        res.status(500).json({ error: 'Failed to update sequence.' });
    }
});

// Admin API to delete a prize (Protected)
app.delete('/api/admin/prizes/:id', verifyAdminJwt, async (req, res) => {
    try {
        await Prize.findByIdAndDelete(req.params.id);
        res.json({ message: 'Prize deleted successfully!' });
    } catch (err) {
        res.status(500).json({ error: 'Failed to delete prize.' });
    }
});

// app.delete('/api/admin/prizes/:id', verifyAdminJwt, async (req, res) => {
//     await Prize.findByIdAndDelete(req.params.id);
//     res.json({ success: true, message: 'Prize deleted.' });
// });

// Manage Committee CRUD
// app.post('/api/admin/committee', verifyAdminJwt, async (req, res) => {
//     const member = new Committee(req.body);
//     await member.save();
//     res.status(201).json({ success: true, member });
// });
app.post('/api/admin/committee', verifyAdminJwt, upload.single('photo'), async (req, res) => {
    try {
        const { id, name, designation, phone } = req.body;
        let updateData = { name, designation, phone };

        if (req.file) {
            updateData.photoUrl = `/uploads/${req.file.filename}`;
        }

        // Check if a valid MongoDB ID is provided and not empty
        if (id && mongoose.Types.ObjectId.isValid(id)) {
            await Committee.findByIdAndUpdate(id, updateData);
            res.json({ message: 'Committee member updated successfully!' });
        } else {
            const count = await Committee.countDocuments();
            await Committee.create({ 
                ...updateData, 
                photoUrl: updateData.photoUrl || '', 
                order: count + 1 
            });
            res.json({ message: 'Committee member added successfully!' });
        }
    } catch (err) {
        console.error("Committee save error:", err);
        res.status(500).json({ error: 'Failed to save committee member.' });
    }
});

// app.delete('/api/admin/committee/:id', verifyAdminJwt, async (req, res) => {
//     await Committee.findByIdAndDelete(req.params.id);
//     res.json({ success: true, message: 'Committee member deleted.' });
// });
app.delete('/api/admin/committee/:id', verifyAdminJwt, async (req, res) => {
    try {
        await Committee.findByIdAndDelete(req.params.id);
        res.json({ message: 'Committee member deleted successfully!' });
    } catch (err) {
        res.status(500).json({ error: 'Failed to delete committee member.' });
    }
});

// Manage Photo Slides CRUD
app.post('/api/admin/slides', verifyAdminJwt, async (req, res) => {
    const slide = new Slide(req.body);
    await slide.save();
    res.status(201).json({ success: true, slide });
});

app.delete('/api/admin/slides/:id', verifyAdminJwt, async (req, res) => {
    await Slide.findByIdAndDelete(req.params.id);
    res.json({ success: true, message: 'Slide deleted.' });
});
// Admin API to update fees, UPI ID, and QR code (Protected)
app.post('/api/admin/config', verifyAdminJwt, upload.single('qrCodeFile'), async (req, res) => {
    try {
        const { playerFee, ownerFee, bothFee, upiId } = req.body;
        
        let updateData = {
            playerFee: Number(playerFee),
            ownerFee: Number(ownerFee),
            bothFee: Number(bothFee),
            upiId
        };

        if (req.file) {
            updateData.qrCodeUrl = `/uploads/${req.file.filename}`;
        }

        await FeeConfig.findOneAndUpdate(
            { key: 'tournament_settings' },
            updateData,
            { upsert: true, returnDocument: 'after' }
        );

        res.json({ message: 'Tournament settings updated successfully!' });
    } catch (err) {
        console.error("Config update error:", err);
        res.status(500).json({ error: 'Failed to update configuration.' });
    }
});
// Public / Admin fetch all bid increment slabs sorted by minPrice
app.get('/api/bid-slabs', async (req, res) => {
    try {
        const slabs = await BidIncrementSlab.find().sort({ minPrice: 1, order: 1 });
        res.json(slabs);
    } catch (err) {
        res.status(500).json({ error: 'Failed to load bid increment slabs.' });
    }
});

// Admin: Create or replace all slabs in one clean save
app.put('/api/admin/bid-slabs', verifyAdminJwt, async (req, res) => {
    try {
        const rawSlabs = Array.isArray(req.body.slabs) ? req.body.slabs : [];
        if (!rawSlabs.length) {
            return res.status(400).json({ error: 'At least one bid increment rule is required.' });
        }

        const sanitized = rawSlabs
            .map((s, idx) => ({
                minPrice: Math.max(0, Number(s.minPrice) || 0),
                maxPrice: s.maxPrice === '' || s.maxPrice === null || s.maxPrice === undefined
                    ? null
                    : Math.max(0, Number(s.maxPrice)),
                increment: Math.max(1, Number(s.increment) || 100),
                order: idx
            }))
            .sort((a, b) => a.minPrice - b.minPrice);

        await BidIncrementSlab.deleteMany({});
        const saved = await BidIncrementSlab.insertMany(sanitized);

        res.json({ success: true, slabs: saved, message: 'Bid increment slabs saved!' });
    } catch (err) {
        console.error('Bid slab save error:', err);
        res.status(500).json({ error: 'Failed to save bid increment slabs.' });
    }
});

// Public: Fetch active social links for frontend buttons
app.get('/api/social-links', async (req, res) => {
    try {
        const links = await SocialLink.find({ isActive: true }).sort({ order: 1 });
        res.json(links);
    } catch (err) {
        console.error('Fetch social links error:', err);
        res.status(500).json({ error: 'Failed to load social links.' });
    }
});

function normalizeExternalUrl(rawUrl) {
    const clean = String(rawUrl || '').trim();
    if (!clean) return '';
    return /^https?:\/\//i.test(clean) ? clean : `https://${clean}`;
}

app.get('/api/social-links', async (req, res) => {
    try {
        const links = await SocialLink.find({ isActive: true }).sort({ order: 1 });
        res.json(links);
    } catch (err) {
        console.error('Fetch social links error:', err);
        res.status(500).json({ error: 'Failed to load social links.' });
    }
});

app.put('/api/admin/social-links', verifyAdminJwt, async (req, res) => {
    try {
        const incomingList = Array.isArray(req.body.links)
            ? req.body.links
            : [req.body];

        const savedLinks = [];

        for (const entry of incomingList) {
            const key = String(entry.key || '').trim().toLowerCase();
            const normalizedUrl = normalizeExternalUrl(entry.url);

            if (!key || !normalizedUrl) {
                return res.status(400).json({
                    error: `Valid URL is required for "${key || 'link'}".`
                });
            }

            const doc = await SocialLink.findOneAndUpdate(
                { key },
                {
                    key,
                    url: normalizedUrl,
                    ...(entry.label !== undefined ? { label: String(entry.label).trim() } : {}),
                    ...(entry.subtitle !== undefined ? { subtitle: String(entry.subtitle).trim() } : {}),
                    ...(entry.isActive !== undefined ? { isActive: Boolean(entry.isActive) } : {}),
                    ...(entry.order !== undefined ? { order: Number(entry.order) || 0 } : {})
                },
                { returnDocument: 'after', upsert: true, runValidators: true }
            );

            savedLinks.push(doc);
        }

        res.json({
            success: true,
            links: savedLinks,
            link: savedLinks[0] || null,
            message: 'Links saved successfully!'
        });
    } catch (err) {
        console.error('Save social links error:', err);
        res.status(500).json({ error: 'Failed to save links.' });
    }
});

// Public Live Auction State for OBS Overlay

let auctionRosterCache = null;
let auctionRosterCacheExpiresAt = 0;

app.get('/api/auction/roster', async (req, res) => {
    res.set('Cache-Control', 'no-store');
    try {
        const now = Date.now();
        if (!auctionRosterCache || auctionRosterCacheExpiresAt <= now) {
            auctionRosterCache = await Registrant.find({
                status: 'Approved',
                role: { $in: ['Player', 'Team Owner', 'Both'] }
            })
                .select('playerId fullName role category address style photoUrl teamLogoUrl walletBalance auctionStatus soldPrice basePrice teamName assignedTeam')
                .sort({ createdAt: -1 })
                .lean();
            auctionRosterCacheExpiresAt = now + 2000;
        }
        res.json({ players: auctionRosterCache });
    } catch (err) {
        console.error('Live auction roster fetch error:', err);
        res.status(500).json({ error: 'Failed to load live auction roster.' });
    }
});

app.get('/api/auction/transport', (req, res) => {
    const sseEnabled = process.env.AUCTION_SSE_ENABLED === 'true' ||
        (process.env.AUCTION_SSE_ENABLED !== 'false' && !process.env.VERCEL);
    res.set('Cache-Control', 'no-store');
    res.json({ sse: sseEnabled });
});

app.get('/api/auction/live', async (req, res) => {
    res.set('Cache-Control', 'no-store');
    try {
        const liveData = await getCachedLiveAuctionPayload();
        res.json(liveData);
    } catch (err) {
        console.error('Live overlay fetch error:', err);
        res.status(500).json({ error: 'Failed to load live auction state.' });
    }
});
const auctionClients = new Set();
let liveAuctionPayloadCache = null;
let liveAuctionPayloadCacheExpiresAt = 0;

async function getCachedLiveAuctionPayload() {
    const now = Date.now();
    if (liveAuctionPayloadCache && liveAuctionPayloadCacheExpiresAt > now) {
        return liveAuctionPayloadCache;
    }
    liveAuctionPayloadCache = await buildLiveAuctionPayload();
    liveAuctionPayloadCacheExpiresAt = now + 250;
    return liveAuctionPayloadCache;
}

function invalidateLiveAuctionPayloadCache() {
    liveAuctionPayloadCache = null;
    liveAuctionPayloadCacheExpiresAt = 0;
    auctionRosterCache = null;
    auctionRosterCacheExpiresAt = 0;
}

function broadcastAuctionUpdate(payload) {
    const message = `data: ${JSON.stringify(payload)}\n\n`;
    for (const client of auctionClients) {
        try {
            client.write(message);
        } catch (err) {
            auctionClients.delete(client);
        }
    }
}

async function buildLiveAuctionPayload() {
    const activePlayer = await Registrant.findOne({
        auctionStatus: { $in: ['Bidding', 'Sold', 'Unsold'] },
        statusChangedAt: { $ne: null }
    }).sort({ statusChangedAt: -1 });

    if (!activePlayer) {
        return {
            status: 'IDLE',
            updatedAt: Date.now(),
            currentBid: 0,
            player: null,
            team: { teamName: 'AWAITING BID', logoUrl: '' }
        };
    }

    const TEN_SECONDS_MS = 10 * 1000;
    const isFinalStatus = activePlayer.auctionStatus === 'Sold' || activePlayer.auctionStatus === 'Unsold';
    const statusChangedMs = activePlayer.statusChangedAt ? new Date(activePlayer.statusChangedAt).getTime() : 0;

    if (isFinalStatus && statusChangedMs && (Date.now() - statusChangedMs > TEN_SECONDS_MS)) {
        return {
            status: 'IDLE',
            updatedAt: Date.now(),
            currentBid: 0,
            player: null,
            team: { teamName: 'AWAITING BID', logoUrl: '' }
        };
    }

    let teamLogoUrl = '';
    const targetTeam = (activePlayer.assignedTeam || '').trim();
    if (targetTeam) {
        const escapedTeam = targetTeam.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const teamOwner = await Registrant.findOne({
            role: { $in: ['Team Owner', 'Both'] },
            teamName: { $regex: new RegExp(`^${escapedTeam}$`, 'i') }
        }).select('teamLogoUrl teamName');
        if (teamOwner) {
            teamLogoUrl = teamOwner.teamLogoUrl || '';
        }
    }

    const status = (activePlayer.auctionStatus || 'IDLE').toUpperCase();
    return {
        status,
        lotId: String(activePlayer._id),
        updatedAt: statusChangedMs || Date.now(),
        remainingFinalMs: isFinalStatus && statusChangedMs
            ? Math.max(0, TEN_SECONDS_MS - (Date.now() - statusChangedMs))
            : null,
        currentBid: activePlayer.soldPrice > 0 ? activePlayer.soldPrice : activePlayer.basePrice,
        player: {
            playerId: activePlayer.playerId || '',
            fullName: activePlayer.fullName,
            category: activePlayer.category,
            style: activePlayer.style,
            age: activePlayer.age,
            address: activePlayer.address,
            basePrice: activePlayer.basePrice,
            photoUrl: activePlayer.photoUrl
        },
        team: {
            teamName: targetTeam || 'AWAITING BID',
            logoUrl: teamLogoUrl
        }
    };
}

// Call this inside your auction admin routes right after updating Registrant
async function pushLiveAuctionUpdate(type = 'LIVE_UPDATE') {
    invalidateLiveAuctionPayloadCache();
    const liveData = await buildLiveAuctionPayload();
    liveAuctionPayloadCache = liveData;
    liveAuctionPayloadCacheExpiresAt = Date.now() + 250;
    broadcastAuctionUpdate({
        type,
        liveData
    });
    return liveData;
}

app.get('/api/auction/stream', async (req, res) => {
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('X-Accel-Buffering', 'no');
    res.flushHeaders?.();

    auctionClients.add(res);

    try {
        const initialLive = await buildLiveAuctionPayload();
        res.write(`data: ${JSON.stringify({ type: initialLive.status, liveData: initialLive })}\n\n`);
    } catch (err) {
        res.write(': connected\n\n');
    }

    const keepAlive = setInterval(() => {
        try {
            res.write(': ping\n\n');
        } catch (err) {
            clearInterval(keepAlive);
            auctionClients.delete(res);
        }
    }, 20000);

    req.on('close', () => {
        clearInterval(keepAlive);
        auctionClients.delete(res);
    });
});

app.use((err, req, res, next) => {
    if (res.headersSent) return next(err);
    if (err instanceof multer.MulterError || err.message?.startsWith('Only JPEG')) {
        return res.status(400).json({ error: err.message });
    }
    console.error('Unhandled request error:', err);
    res.status(500).json({ error: 'Request failed.' });
});

// Start Server
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`Modular BGPL Server active at http://localhost:${PORT}`));