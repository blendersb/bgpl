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
const app = express();
const bcrypt = require('bcrypt');
const { type } = require('os');


// 1. Trust proxy first (required behind Nginx / Cloudflare / VPS reverse proxy)
app.set('trust proxy', 1);

// 2. Core security & body parsing
app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors({ origin: process.env.CLIENT_URL || '*', credentials: true }));
app.use(express.json({ limit: '15mb' }));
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

const overlayPollLimiter = rateLimit({
    windowMs: 1 * 60 * 1000, // 1 minute
    max: 120,
    message: { error: 'Overlay polling rate limit exceeded.' },
    standardHeaders: true,
    legacyHeaders: false
});

app.use('/api/auction/live', overlayPollLimiter);
app.use('/api/register/auth', authOrWriteLimiter);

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
const uploadDir = path.join(__dirname, 'public/uploads');
if (!fs.existsSync(uploadDir)) {
    fs.mkdirSync(uploadDir, { recursive: true });
}

// Configure Multer storage
const storage = multer.diskStorage({
    destination: (req, file, cb) => {
        cb(null, uploadDir);
    },
    filename: (req, file, cb) => {
        const uniqueSuffix = Date.now() + '-' + Math.round(Math.random() * 1E9);
        cb(null, file.fieldname + '-' + uniqueSuffix + path.extname(file.originalname));
    }
});

const upload = multer({ storage });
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
    await recalculatePointTable();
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
    // pendingEdit: {
    //     fullName: { type: String },
    //     photoUrl: { type: String },
    //     phone: { type: String },
    //     email: { type: String },
    //     paymentScreenshotUrl: { type: String },
    //     maskedAadhaar: { type: String },
    //     hasPendingChanges: { type: Boolean, default: false }
    // },
    createdAt: { type: Date, default: Date.now }
});
// Middleware to auto-generate playerId ONLY on document creation
registrantSchema.pre('validate', function(next) {
    if (this.isNew && !this.playerId) {
        const randomFourDigits = Math.floor(1000 + Math.random() * 9000);
        this.playerId = `BGPL-${randomFourDigits}`;
    }
    next();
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
    status: { type: String, enum: ['Scheduled', 'Live', 'Completed'], default: 'Scheduled' },
    result: { type: String, default: 'TBD' },
    wonTeam: { type: String, default: '' },
    liveUrl: { type: String, default: '' }
});

const pointTableSchema = new mongoose.Schema({
    teamName: { type: String, required: true, trim: true },
    teamKey: { type: String, required: true, unique: true, trim: true, lowercase: true },
    played: { type: Number, default: 0 },
    won: { type: Number, default: 0 },
    lost: { type: Number, default: 0 },
    tied: { type: Number, default: 0 },
    noResult: { type: Number, default: 0 },
    points: { type: Number, default: 0 },
    nrr: { type: Number, default: 0 },
    isManualOverride: { type: Boolean, default: false },
    updatedAt: { type: Date, default: Date.now }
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
    qrCodeUrl: { type: String, default: '/uploads/qr-default.png' },
    pointTableFooter: { type: String, default: 'TOP 2 TEAMS QUALIFY FOR THE NEXT ROUND' }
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



registrantSchema.pre('save', async function(next) {
    if (!this.isModified('password')) return next();
    this.password = await bcrypt.hash(this.password, 10);
    next();
});
const Rule = mongoose.model('Rule', ruleSchema);
const About = mongoose.model('About', aboutSchema);
const Registrant = mongoose.model('Registrant', registrantSchema);
const Notice = mongoose.model('Notice', noticeSchema);
const Match = mongoose.model('Match', matchSchema);
const PointTable = mongoose.model('PointTable', pointTableSchema);
const Prize = mongoose.model('Prize', prizeSchema);
const Committee = mongoose.model('Committee', committeeSchema);
const Slide = mongoose.model('Slide', slideSchema);
const FeeConfig = mongoose.model('FeeConfig', feesSchema);
const BidIncrementSlab = mongoose.model('BidIncrementSlab', bidIncrementSlabSchema);
const SocialLink = mongoose.model('SocialLink', socialLinkSchema);
// ==========================================
// 4. AUTHENTICATION & JWT MIDDLEWARE
// ==========================================

const verifyAdminJwt = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    if (!token) return res.status(403).json({ error: 'Admin access token required.' });

    jwt.verify(token, process.env.JWT_SECRET || 'supersecret_jwt_key', (err, user) => {
        if (err) return res.status(403).json({ error: 'Invalid or expired session token.' });
        req.user = user;
        next();
    });
};

// Admin Login Route
app.post('/api/admin/login', (req, res) => {
    const { username, pin } = req.body;
    const expectedUser = process.env.ADMIN_USER || 'admin';
    const expectedPin = process.env.ADMIN_PLAINTEXT_PIN || 'admin123';

    if (username === expectedUser && pin === expectedPin) {
        const token = jwt.sign({ role: 'admin' }, process.env.JWT_SECRET || 'supersecret_jwt_key', { expiresIn: '6h' });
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
        const matches = await Match.find({}).sort({ matchDate: 1 });
        const pointTable = await PointTable.find({}).sort({ points: -1, nrr: -1, won: -1, teamName: 1 }).lean();
        const prizes = await Prize.find({}).sort({ order: 1, amount: -1 });
        const committee = await Committee.find({}).sort({ order: 1 });
        const slides = await Slide.find().sort({ order: 1 });
        //const approvedPlayers = await Registrant.find({ status: 'Approved' }).select('-__v');
        const rules = await Rule.find().sort({ ruleNumber: 1 });
        const about = await About.findOne() || { title: 'About the League', content: 'The Bamundi Gram Premier League (BGPL) brings together local cricket talent...' };
        const feeCfg = await FeeConfig.findOne({ key: 'tournament_settings' }).select('pointTableFooter').lean();
        const pointTableFooter = (feeCfg && feeCfg.pointTableFooter) ? feeCfg.pointTableFooter : 'TOP 2 TEAMS QUALIFY FOR THE NEXT ROUND';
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
        const approvedPlayers = await Registrant.find(query).select('-__v');
        res.json({ notices, matches, pointTable, pointTableFooter, prizes, committee, slides, players: approvedPlayers, rules, about });
    } catch (err) {
        res.status(500).json({ error: 'Could not fetch tournament data.' });
    }
});


app.get('/api/public/dataall', async (req, res) => {
    res.set('Cache-Control', 'no-store');
    try {
        const { filter } = req.query;
        const notices = await Notice.find().sort({ createdAt: -1 });
        const matches = await Match.find({}).sort({ matchDate: 1 });
        const pointTable = await PointTable.find({}).sort({ points: -1, nrr: -1, won: -1, teamName: 1 }).lean();
        const prizes = await Prize.find({}).sort({ order: 1, amount: -1 });
        const committee = await Committee.find({}).sort({ order: 1 });
        const slides = await Slide.find().sort({ order: 1 });
        //const approvedPlayers = await Registrant.find({ status: 'Approved' }).select('-__v');
        const rules = await Rule.find().sort({ ruleNumber: 1 });
        const about = await About.findOne() || { title: 'About the League', content: 'The Bamundi Gram Premier League (BGPL) brings together local cricket talent...' };
        const socialLinks = await SocialLink.find({ isActive: true }).sort({ order: 1 }).lean();
        const feeCfg = await FeeConfig.findOne({ key: 'tournament_settings' }).select('pointTableFooter').lean();
        const pointTableFooter = (feeCfg && feeCfg.pointTableFooter) ? feeCfg.pointTableFooter : 'TOP 2 TEAMS QUALIFY FOR THE NEXT ROUND';
        // Build query filter based on request parameter
        let query = {};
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
        let approvedPlayers = await Registrant.find(query).select('-__v').lean();;
        approvedPlayers = approvedPlayers.map((player) => {
        const walletBalance = typeof player.walletBalance === 'number' ? player.walletBalance : 0;
        const spent = (walletBalance!==0) ? Math.max(0, 20000 - walletBalance) : 0;

        return {
            ...player,
            spent,
        };
        });
        res.json({ notices, matches, pointTable, pointTableFooter, prizes, committee, slides, players: approvedPlayers, rules, about, socialLinks });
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
const REGISTRATION_DEADLINE = new Date('2026-12-18T23:59:59+05:30').getTime();

function cleanupUploadedFiles(files) {
    if (!files) return;
    Object.values(files).flat().forEach(file => {
        if (file && file.path) {
            fs.unlink(file.path, () => {});
        }
    });
}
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
    try {
        // 1. Block registration once the deadline has passed
        const adminUser = await getOptionalAdminFromRequest(req);
        const isFromAdmin = Boolean(adminUser);

        if (!isFromAdmin && Date.now() >= REGISTRATION_DEADLINE) {
            cleanupUploadedFiles(req.files);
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

        await registrant.save();
        res.status(201).json({ success: true, message: 'Registration submitted successfully!' });
    } catch (err) {
        console.error("Registration error:", err);
        if (err.code === 11000) {
            return res.status(400).json({ error: 'A record with this phone or email already exists.' });
        }
        res.status(500).json({ error: 'Registration submission failed.' });
    }
});

// --- 2. AUTHENTICATE & FETCH PROFILE FOR EDITING ---
app.post('/api/register/auth', async (req, res) => {
    try {
        const { identifier, password } = req.body; // identifier can be phone or email
        if (!identifier || !password) {
            return res.status(400).json({ error: 'Please provide phone/email and password.' });
        }

        const registrant = await Registrant.findOne({
            $or: [{ phone: identifier }, { email: identifier }]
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
        res.json({ success: true, registrant: userData });
    } catch (err) {
        res.status(500).json({ error: 'Authentication failed.' });
    }
});

// --- 3. SECURE PROFILE UPDATE ROUTE ---
app.put('/api/register/:id', registrationUploads, async (req, res) => {
    try {
        const { id } = req.params;
        const { fullName, role, age, phone, email, password, newPassword, teamName, address, aadhaar, description, category, style, jerseySize } = req.body;
        // Properly parse adminEdit string from FormData to boolean
        const adminEdit = req.body.adminEdit === 'true' || req.body.adminEdit === true;
        
        const registrant = await Registrant.findById(id);
        if (!registrant) {
            return res.status(404).json({ error: 'Registrant not found.' });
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

        await registrant.save();
        res.json({ success: true, message: 'Profile updated successfully!' });
    } catch (err) {
        console.error("Update error:", err);
        res.status(500).json({ error: 'Failed to update profile.' });
    }
});

// Self-Service Profile Edit Request (Staged until Admin approval)
app.post('/api/profile/request-edit', async (req, res) => {
    try {
        const { phone, fullName, photoUrl, paymentScreenshotUrl, aadhaar } = req.body;
        if (!phone) return res.status(400).json({ error: 'Phone number is required.' });

        const registrant = await Registrant.findOne({ phone });
        if (!registrant) return res.status(404).json({ error: 'Profile not found.' });

        let maskedAadhaar = registrant.maskedAadhaar;
        if (aadhaar && aadhaar.length >= 4) {
            maskedAadhaar = `XXXX-XXXX-${aadhaar.slice(-4)}`;
        }

        // Store into pendingEdit sub-document queue
        registrant.pendingEdit = {
            fullName: fullName || registrant.fullName,
            photoUrl: photoUrl !== undefined ? photoUrl : registrant.photoUrl,
            paymentScreenshotUrl: paymentScreenshotUrl !== undefined ? paymentScreenshotUrl : registrant.paymentScreenshotUrl,
            maskedAadhaar,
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
        res.json(config);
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
    const updated = await Rule.findByIdAndUpdate(req.params.id, req.body, { new: true });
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
        const registrants = await Registrant.find().sort({ createdAt: -1 });
        res.json(registrants);
    } catch (err) {
        res.status(500).json({ error: 'Could not fetch registrants list.' });
    }
});

// Approve or Reject Staged Profile Edits


// Update Registrant (Approval Status / Auction Prices)
// app.put('/api/admin/registrant/:id', verifyAdminJwt, async (req, res) => {
//     try {
//         const updated = await Registrant.findByIdAndUpdate(req.params.id, req.body, { new: true });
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
async function findTeamOwnerByName(teamName) {
    const clean = String(teamName || '').trim().replace(/\s+/g, ' ');
    if (!clean || clean.toLowerCase() === 'none') return null;

    // Build regex that ignores leading/trailing spaces and collapses internal whitespace
    const flexiblePattern = clean
        .split(' ')
        .map(escapeRegex)
        .join('\\s+');

    const regex = new RegExp(`^\\s*${flexiblePattern}\\s*$`, 'i');

    // 1. Prefer Approved Team Owner / Both
    let owner = await Registrant.findOne({
        role: { $in: ['Team Owner', 'Both'] },
        status: 'Approved',
        teamName: { $regex: regex }
    });

    // 2. Fallback to any Team Owner / Both matching that teamName
    if (!owner) {
        owner = await Registrant.findOne({
            role: { $in: ['Team Owner', 'Both'] },
            teamName: { $regex: regex }
        });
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

//         const updated = await Registrant.findByIdAndUpdate(req.params.id, updatePayload, { new: true });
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
//         const updated = await Registrant.findByIdAndUpdate(req.params.id, req.body, { new: true });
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
    try {
        const targetPlayer = await Registrant.findById(req.params.id);
        if (!targetPlayer) {
            return res.status(404).json({ error: 'Registrant not found.' });
        }

        const nextStatus = req.body.auctionStatus !== undefined
            ? String(req.body.auctionStatus).trim()
            : String(targetPlayer.auctionStatus || '').trim();

        const nextSoldPrice = req.body.soldPrice !== undefined
            ? Math.max(0, toNum(req.body.soldPrice))
            : Math.max(0, toNum(targetPlayer.soldPrice));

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

        const prevOwner = hasPrevCharge ? await findTeamOwnerByName(prevTeam) : null;
        const nextOwner = (hasNextCharge || shouldCheckReserve)
            ? await findTeamOwnerByName(nextTeam)
            : null;

        // Alert if player is marked Sold/Bidding with a team & price but no matching Team Owner exists
        if ((hasNextCharge || shouldCheckReserve) && !nextOwner) {
            return res.status(400).json({
                error: `Team owner not found for team "${nextTeam}". Check that the team name matches the Team Owner's record.`
            });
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
            });

            const remainingSlotsNeeded = Math.max(0, MIN_TEAM_SIZE - (currentSoldCount + 1));
            const reservedForRemaining = remainingSlotsNeeded * MIN_PLAYER_BASE_PRICE;
            const maxAllowedBid = Math.max(0, availableForNext - reservedForRemaining);

            if (availableForNext < nextSoldPrice) {
                return res.status(400).json({
                    error: `Insufficient wallet balance for team "${nextTeam}" (${nextOwner.fullName}). Available: ₹${availableForNext}, Required: ₹${nextSoldPrice}.`
                });
            }

            if (nextSoldPrice > maxAllowedBid) {
                return res.status(400).json({
                    error: `Bid blocked for "${nextTeam}". Team has ${currentSoldCount} player(s) and must keep ₹${reservedForRemaining} reserved for ${remainingSlotsNeeded} remaining player(s) (₹${MIN_PLAYER_BASE_PRICE} each to reach ${MIN_TEAM_SIZE}). Available: ₹${availableForNext}, Max allowed bid: ₹${maxAllowedBid}, Attempted: ₹${nextSoldPrice}.`
                });
            }
        }

        // Apply wallet adjustments atomically only on Sold transitions/updates/refunds
        if (sameOwner) {
            const netDelta = nextSoldPrice - prevPrice;
            if (netDelta !== 0) {
                await Registrant.findByIdAndUpdate(nextOwner._id, {
                    $inc: { walletBalance: -netDelta }
                });
            }
        } else {
            if (prevOwner) {
                await Registrant.findByIdAndUpdate(prevOwner._id, {
                    $inc: { walletBalance: prevPrice }
                });
            }
            if (hasNextCharge && nextOwner) {
                await Registrant.findByIdAndUpdate(nextOwner._id, {
                    $inc: { walletBalance: -nextSoldPrice }
                });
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
            ...req.body,
            auctionStatus: nextStatus,
            soldPrice: finalSoldPrice,
            assignedTeam: finalAssignedTeam,
            soldAt: nextIsSold ? now : null,
            statusChangedAt: isLiveStatus ? now : targetPlayer.statusChangedAt
        };

        // Prevent accidentally overwriting walletBalance if a Team Owner ('Both') is being auctioned
        delete updatePayload.walletBalance;

        const updated = await Registrant.findByIdAndUpdate(req.params.id, updatePayload, { new: true });
        pushLiveAuctionUpdate();
        res.json({ success: true, updated, message: 'Auction details saved successfully!' });
    } catch (err) {
        console.error("Auction update error:", err);
        res.status(500).json({ error: err.message || 'Failed to update record.' });
    }
});

app.delete('/api/admin/registrant/:id', verifyAdminJwt, async (req, res) => {
    try {
        const registrant = await Registrant.findById(req.params.id);
        if (!registrant) {
            return res.status(404).json({ error: 'Registrant not found.' });
        }

        // Scenario 1: Deleting a Player -> Refund sold price to team owner's wallet
        if (registrant.role === 'Player') {
            const soldPrice = Number(registrant.soldPrice) || 0;
            const assignedTeam = registrant.assignedTeam ? registrant.assignedTeam.trim() : '';

            if (assignedTeam && soldPrice > 0) {
                // Find the owner of this team
                const teamOwner = await Registrant.findOne({
                    role: { $in: ['Team Owner', 'Both'] },
                    teamName: { $regex: new RegExp(`^${assignedTeam}$`, 'i') }
                });

                if (teamOwner) {
                    const currentBalance = teamOwner.walletBalance 
                        ? (typeof teamOwner.walletBalance.toNumber === 'function' ? teamOwner.walletBalance.toNumber() : Number(teamOwner.walletBalance)) 
                        : 0;

                    // Refund the sold price back to the team owner's wallet
                    // Refund the sold price and cap it strictly at the 25,000 maximum limit
                    const totalBalance = currentBalance + soldPrice;
                    teamOwner.walletBalance = Math.min(20000, totalBalance);
                    await teamOwner.save();
                }
            }
        }

        // Scenario 2: Deleting a Team Owner -> Reset all players assigned to this team
        if ((registrant.role === 'Team Owner' || registrant.role === 'Both') && registrant.teamName) {
            const teamName = registrant.teamName.trim();
            if (teamName) {
                await Registrant.updateMany(
                    { assignedTeam: { $regex: new RegExp(`^${teamName}$`, 'i') } },
                    {
                        $set: {
                            assignedTeam: '',
                            soldPrice: 0,
                            auctionStatus: 'Unsold', // Or whatever your default status is for available players
                            teamDesignation: ''
                        }
                    }
                );
            }
        }

        // Delete the registrant record
        await Registrant.findByIdAndDelete(req.params.id);

        res.json({ success: true, message: 'Registrant deleted and related records updated successfully.' });
    } catch (err) {
        console.error("Delete error:", err);
        res.status(500).json({ error: 'Failed to delete record.' });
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

// ==========================================
// POINT TABLE AUTO-CALCULATION HELPER
// ==========================================
function cleanTeamDisplay(val) {
    return String(val || '').trim().replace(/\s+/g, ' ');
}

function getTeamKey(val) {
    return cleanTeamDisplay(val).toLowerCase();
}

function sanitizeLiveUrl(rawUrl) {
    const clean = String(rawUrl || '').trim();
    if (!clean) return '';
    if (/^javascript:/i.test(clean) || /^data:/i.test(clean)) return '';
    return /^https?:\/\//i.test(clean) ? clean : `https://${clean}`;
}

async function recalculatePointTable({ forceResetManual = false } = {}) {
    const [owners, matches, existingRows] = await Promise.all([
        Registrant.find({ role: { $in: ['Team Owner', 'Both'] } }).select('teamName').lean(),
        Match.find({}).lean(),
        PointTable.find({}).lean()
    ]);

    const existingMap = new Map();
    const statsMap = new Map();

    const ensureTeam = (rawName) => {
        const display = cleanTeamDisplay(rawName);
        if (!display || display.toLowerCase() === 'none') return null;
        const key = display.toLowerCase();
        if (!statsMap.has(key)) {
            statsMap.set(key, {
                teamName: display,
                teamKey: key,
                played: 0,
                won: 0,
                lost: 0,
                tied: 0,
                noResult: 0,
                points: 0
            });
        }
        return key;
    };

    existingRows.forEach((row) => {
        const key = getTeamKey(row.teamKey || row.teamName);
        if (!key) return;
        existingMap.set(key, row);
        ensureTeam(row.teamName);
    });

    owners.forEach((o) => ensureTeam(o.teamName));

    matches.forEach((m) => {
        const keyA = ensureTeam(m.teamA);
        const keyB = ensureTeam(m.teamB);
        if (!keyA || !keyB || keyA === keyB) return;

        if (String(m.status || '').trim() !== 'Completed') return;

        const outcomeRaw = cleanTeamDisplay(m.wonTeam).toLowerCase();
        if (!outcomeRaw || outcomeRaw === 'tbd' || outcomeRaw === 'none') return;

        const statA = statsMap.get(keyA);
        const statB = statsMap.get(keyB);

        if (outcomeRaw === keyA) {
            statA.played += 1;
            statA.won += 1;
            statA.points += 2;
            statB.played += 1;
            statB.lost += 1;
        } else if (outcomeRaw === keyB) {
            statB.played += 1;
            statB.won += 1;
            statB.points += 2;
            statA.played += 1;
            statA.lost += 1;
        } else if (outcomeRaw === 'tie' || outcomeRaw === 'tied') {
            statA.played += 1;
            statA.tied += 1;
            statA.points += 1;
            statB.played += 1;
            statB.tied += 1;
            statB.points += 1;
        } else if (outcomeRaw === 'no result' || outcomeRaw === 'nr' || outcomeRaw === 'abandoned') {
            statA.played += 1;
            statA.noResult += 1;
            statA.points += 1;
            statB.played += 1;
            statB.noResult += 1;
            statB.points += 1;
        }
    });

    const ops = [];
    for (const [key, stat] of statsMap.entries()) {
        const existing = existingMap.get(key);
        if (existing && existing.isManualOverride && !forceResetManual) {
            continue;
        }
        ops.push({
            updateOne: {
                filter: { teamKey: key },
                update: {
                    $set: {
                        teamName: existing?.teamName || stat.teamName,
                        teamKey: key,
                        played: stat.played,
                        won: stat.won,
                        lost: stat.lost,
                        tied: stat.tied,
                        noResult: stat.noResult,
                        points: stat.points,
                        nrr: existing ? Number(existing.nrr) || 0 : 0,
                        isManualOverride: false,
                        updatedAt: new Date()
                    }
                },
                upsert: true
            }
        });
    }

    if (ops.length > 0) {
        await PointTable.bulkWrite(ops);
    }

    return PointTable.find({}).sort({ points: -1, nrr: -1, won: -1, teamName: 1 }).lean();
}

// Manage Matches CRUD
app.get('/api/admin/matches', verifyAdminJwt, async (req, res) => {
    try {
        const matches = await Match.find({}).sort({ matchDate: 1 }).lean();
        res.json(matches);
    } catch (err) {
        res.status(500).json({ error: 'Failed to load matches.' });
    }
});

app.post('/api/admin/matches', verifyAdminJwt, async (req, res) => {
    try {
        const teamA = cleanTeamDisplay(req.body.teamA);
        const teamB = cleanTeamDisplay(req.body.teamB);
        if (!teamA || !teamB) {
            return res.status(400).json({ error: 'Both Team A and Team B are required.' });
        }
        if (teamA.toLowerCase() === teamB.toLowerCase()) {
            return res.status(400).json({ error: 'Team A and Team B must be different.' });
        }

        const status = ['Scheduled', 'Live', 'Completed'].includes(req.body.status)
            ? req.body.status
            : 'Scheduled';

        const match = new Match({
            teamA,
            teamB,
            venue: String(req.body.venue || '').trim(),
            matchDate: req.body.matchDate,
            status,
            result: String(req.body.result || 'TBD').trim() || 'TBD',
            wonTeam: String(req.body.wonTeam || '').trim(),
            liveUrl: sanitizeLiveUrl(req.body.liveUrl)
        });
        await match.save();
        const pointTable = await recalculatePointTable();
        res.status(201).json({ success: true, match, pointTable });
    } catch (err) {
        res.status(400).json({ error: err.message || 'Failed to schedule match.' });
    }
});

app.put('/api/admin/matches/:id', verifyAdminJwt, async (req, res) => {
    try {
        const { id } = req.params;
        if (!mongoose.Types.ObjectId.isValid(id)) {
            return res.status(400).json({ error: 'Invalid match ID.' });
        }

        const existing = await Match.findById(id);
        if (!existing) {
            return res.status(404).json({ error: 'Match not found.' });
        }

        const teamA = req.body.teamA !== undefined ? cleanTeamDisplay(req.body.teamA) : existing.teamA;
        const teamB = req.body.teamB !== undefined ? cleanTeamDisplay(req.body.teamB) : existing.teamB;
        if (!teamA || !teamB) {
            return res.status(400).json({ error: 'Both Team A and Team B are required.' });
        }
        if (teamA.toLowerCase() === teamB.toLowerCase()) {
            return res.status(400).json({ error: 'Team A and Team B must be different.' });
        }

        const status = req.body.status !== undefined
            ? (['Scheduled', 'Live', 'Completed'].includes(req.body.status) ? req.body.status : existing.status)
            : existing.status;

        const updateFields = {
            teamA,
            teamB,
            venue: req.body.venue !== undefined ? String(req.body.venue).trim() : existing.venue,
            matchDate: req.body.matchDate !== undefined ? req.body.matchDate : existing.matchDate,
            status,
            result: req.body.result !== undefined ? (String(req.body.result).trim() || 'TBD') : existing.result,
            wonTeam: req.body.wonTeam !== undefined ? String(req.body.wonTeam).trim() : existing.wonTeam,
            liveUrl: req.body.liveUrl !== undefined ? sanitizeLiveUrl(req.body.liveUrl) : existing.liveUrl
        };

        const match = await Match.findByIdAndUpdate(id, updateFields, { new: true, runValidators: true });
        const pointTable = await recalculatePointTable();
        res.json({ success: true, match, pointTable, message: 'Match updated and point table synced!' });
    } catch (err) {
        res.status(400).json({ error: err.message || 'Failed to update match.' });
    }
});

app.delete('/api/admin/matches/:id', verifyAdminJwt, async (req, res) => {
    try {
        await Match.findByIdAndDelete(req.params.id);
        const pointTable = await recalculatePointTable();
        res.json({ success: true, pointTable, message: 'Match deleted.' });
    } catch (err) {
        res.status(500).json({ error: 'Failed to delete match.' });
    }
});

// Point Table Public & Admin Routes
app.get('/api/point-table', async (req, res) => {
    res.set('Cache-Control', 'no-store');
    try {
        const count = await PointTable.countDocuments();
        const rows = count === 0
            ? await recalculatePointTable()
            : await PointTable.find({}).sort({ points: -1, nrr: -1, won: -1, teamName: 1 }).lean();
        res.json(rows);
    } catch (err) {
        res.status(500).json({ error: 'Failed to load point table.' });
    }
});

app.get('/api/admin/point-table', verifyAdminJwt, async (req, res) => {
    try {
        const rows = await recalculatePointTable();
        res.json(rows);
    } catch (err) {
        res.status(500).json({ error: 'Failed to load point table.' });
    }
});

app.post('/api/admin/point-table/recalculate', verifyAdminJwt, async (req, res) => {
    try {
        const forceResetManual = Boolean(req.body && req.body.forceResetManual);
        const pointTable = await recalculatePointTable({ forceResetManual });
        res.json({
            success: true,
            pointTable,
            message: forceResetManual
                ? 'All teams recalculated from matches!'
                : 'Point table synced from matches (manual overrides preserved).'
        });
    } catch (err) {
        res.status(500).json({ error: 'Failed to recalculate point table.' });
    }
});

app.post('/api/admin/point-table/reset/:id', verifyAdminJwt, async (req, res) => {
    try {
        const { id } = req.params;
        if (!mongoose.Types.ObjectId.isValid(id)) {
            return res.status(400).json({ error: 'Invalid point table ID.' });
        }
        const row = await PointTable.findByIdAndUpdate(id, { isManualOverride: false }, { new: true });
        if (!row) return res.status(404).json({ error: 'Team row not found.' });
        const pointTable = await recalculatePointTable();
        res.json({ success: true, pointTable, message: `"${row.teamName}" reset to auto-calculation.` });
    } catch (err) {
        res.status(500).json({ error: 'Failed to reset team row.' });
    }
});

app.put('/api/admin/point-table/footer', verifyAdminJwt, async (req, res) => {
    try {
        const footerText = String(req.body && req.body.pointTableFooter || '').trim();
        const savedText = footerText || 'TOP 2 TEAMS QUALIFY FOR THE NEXT ROUND';

        await FeeConfig.findOneAndUpdate(
            { key: 'tournament_settings' },
            { $set: { pointTableFooter: savedText } },
            { upsert: true, new: true }
        );

        res.json({
            success: true,
            pointTableFooter: savedText,
            message: 'Point table footer updated!'
        });
    } catch (err) {
        res.status(500).json({ error: 'Failed to update point table footer.' });
    }
});

app.put('/api/admin/point-table/:id', verifyAdminJwt, async (req, res) => {
    try {
        const { id } = req.params;
        if (!mongoose.Types.ObjectId.isValid(id)) {
            return res.status(400).json({ error: 'Invalid point table ID.' });
        }

        const row = await PointTable.findById(id);
        if (!row) return res.status(404).json({ error: 'Team row not found.' });

        const toInt = (v, fallback) => {
            const n = Number(v);
            return Number.isFinite(n) ? Math.max(0, Math.floor(n)) : fallback;
        };
        const toFloat = (v, fallback) => {
            const n = Number(v);
            return Number.isFinite(n) ? Number(n.toFixed(3)) : fallback;
        };

        const played = toInt(req.body.played, row.played);
        const won = toInt(req.body.won, row.won);
        const lost = toInt(req.body.lost, row.lost);
        const tied = toInt(req.body.tied, row.tied);
        const noResult = toInt(req.body.noResult, row.noResult);
        const points = req.body.points !== undefined ? toInt(req.body.points, row.points) : (won * 2 + tied + noResult);
        const nrr = toFloat(req.body.nrr, row.nrr);
        const isManualOverride = req.body.isManualOverride !== undefined ? Boolean(req.body.isManualOverride) : true;

        row.played = played;
        row.won = won;
        row.lost = lost;
        row.tied = tied;
        row.noResult = noResult;
        row.points = points;
        row.nrr = nrr;
        row.isManualOverride = isManualOverride;
        row.updatedAt = new Date();
        await row.save();

        const pointTable = await PointTable.find({}).sort({ points: -1, nrr: -1, won: -1, teamName: 1 }).lean();
        res.json({ success: true, row, pointTable, message: `"${row.teamName}" updated!` });
    } catch (err) {
        res.status(400).json({ error: err.message || 'Failed to update point table row.' });
    }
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
            { upsert: true, new: true }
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
                { new: true, upsert: true, runValidators: true }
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

app.get('/api/auction/live', async (req, res) => {
    res.set('Cache-Control', 'no-store');
    try {
        // 1. Prioritize whoever is actively in 'Bidding'
        // let activePlayer = await Registrant.findOne({ auctionStatus: 'Bidding' })
        //     .sort({ updatedAt: -1, createdAt: -1 });

        // 2. Otherwise show the most recently 'Sold' or 'Unsold' player
        const activePlayer = await Registrant.findOne({
            auctionStatus: { $in: ['Bidding', 'Sold', 'Unsold'] },
            statusChangedAt: { $ne: null }
        }).sort({ statusChangedAt: -1 });

        if (!activePlayer) {
            return res.json({ status: 'IDLE' });
        }
        // If Sold or Unsold and older than 10 seconds, return IDLE
        const TEN_SECONDS_MS = 10 * 1000;
        const isFinalStatus = activePlayer.auctionStatus === 'Sold' || activePlayer.auctionStatus === 'Unsold';
        if (isFinalStatus && activePlayer.statusChangedAt) {
            const elapsed = Date.now() - new Date(activePlayer.statusChangedAt).getTime();
            if (elapsed > TEN_SECONDS_MS) {
                return res.json({ status: 'IDLE' });
            }
        }

        // Look up the leading/winning team's logo from the Team Owner / Both record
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

        res.json({
            status: (activePlayer.auctionStatus || 'IDLE').toUpperCase(), // 'BIDDING', 'SOLD', or 'UNSOLD'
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
        });
    } catch (err) {
        console.error('Live overlay fetch error:', err);
        res.status(500).json({ error: 'Failed to load live auction state.' });
    }
});
const auctionClients = new Set();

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
    const liveData = await buildLiveAuctionPayload();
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
// Start Server
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`Modular BGPL Server active at http://localhost:${PORT}`));