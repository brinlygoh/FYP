require('dotenv').config();

const express = require('express');
const session = require('express-session');
const bcrypt = require('bcrypt');
const db = require('./config/db');
const { csrfSync } = require('csrf-sync');
const { rateLimit } = require('express-rate-limit');

const app = express();
const PORT = 3000;

// INTENTIONALLY INSECURE LAB MODE.
 // Never enable on a public/production server.
 const ENABLE_VULNERABLE_LAB =
     process.env.ENABLE_VULNERABLE_LAB === 'true' &&
     process.env.NODE_ENV !== 'production';

 // Normal mode requires an admin role.
 // Lab mode deliberately skips the role check.
 const adminAccessForLab = (req, res, next) => {
     if (ENABLE_VULNERABLE_LAB) return next();
     return requireRole('admin')(req, res, next);
 };

const path = require('path');

// Credit card definitions
// no need the hardcoded card number, expiry or verification code inside this object.
const DEMO_CARDS = Object.freeze({
    visa_demo: {
        card_brand: 'Visa Test'
    },

    mastercard_demo: {
        card_brand: 'Mastercard Test'
    }
});


// Set up EJS and static files
app.set('view engine', 'ejs');
app.use(express.static('public'));
app.use(express.urlencoded({ extended: false }));

// ============================================
// SESSION CONFIGURATION
// ============================================

if (!process.env.SESSION_SECRET) {
    throw new Error('SESSION_SECRET is missing from your .env file.');
}

app.use(session({
    name: 'campustech.sid',
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: {
        httpOnly: true,
        sameSite: 'lax',
        secure: process.env.NODE_ENV === 'production',
        maxAge: 30 * 60 * 1000
    }
}));

// ============================================
// CSRF PROTECTION
// ============================================

const {
    generateToken,
    csrfSynchronisedProtection
} = csrfSync({
    getTokenFromRequest: (req) => req.body?._csrf
});

app.use(csrfSynchronisedProtection);

app.use((req, res, next) => {
    res.locals.csrfToken = generateToken(req);
    next();
});

// ============================================
// LOGIN RATE LIMITING
// ============================================

const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 5,
    standardHeaders: 'draft-8',
    legacyHeaders: false,
    skipSuccessfulRequests: true,

    handler: (req, res) => {
        return res.status(429).render('login', {
            error: 'Too many failed login attempts. Please try again after 15 minutes.'
        });
    }
});

// ============================================
// AUTHENTICATION MIDDLEWARE
// ============================================

function requireLogin(req, res, next) {
    if (!req.session.user) {
        return res.redirect('/');
    }

    next();
}

function requireRole(role) {
    return (req, res, next) => {
        if (!req.session.user) {
            return res.redirect('/');
        }

        if (req.session.user.role !== role) {
            return res.status(403).send(
                'Access denied: insufficient permissions.'
            );
        }

        next();
    };
}

// ============================================
// EQUIPMENT ICONS
// ============================================

const equipmentIcons = {
    Laptop: '💻',
    Monitor: '🖥️',
    Keyboard: '⌨️',
    Mouse: '🖱️'
};

// ============================================
// LOGIN AND REGISTRATION
// ============================================

// Login page
app.get('/', (req, res) => {
    res.render('login', { error: null });
});

// Registration page
app.get('/register', (req, res) => {
    res.render('register', { error: null });
});

// Register a new student account
app.post('/register', async (req, res) => {
    const username = (req.body.username || '').trim();
    const password = req.body.password || '';

    const validPassword =
        password.length >= 8 &&
        /[A-Z]/.test(password) &&
        /[a-z]/.test(password) &&
        /[0-9]/.test(password);

    if (username.length < 3 || username.length > 50) {
        return res.status(400).render('register', {
            error: 'Username must be between 3 and 50 characters.'
        });
    }

    if (!validPassword) {
        return res.status(400).render('register', {
            error: 'Password must be at least 8 characters and contain an uppercase letter, a lowercase letter, and a number.'
        });
    }

    try {
        const passwordHash = await bcrypt.hash(password, 12);

        await db.execute(
            `INSERT INTO users (username, password_hash, role)
             VALUES (?, ?, ?)`,
            [username, passwordHash, 'student']
        );

        return res.redirect('/');
    } catch (error) {
        if (error.code === 'ER_DUP_ENTRY') {
            return res.status(409).render('register', {
                error: 'That username is already taken. Please choose another.'
            });
        }

        console.error('Registration failed:', error.message);

        return res.status(500).render('register', {
            error: 'Registration failed. Please try again.'
        });
    }
});

// Verify login details with rate limiting
app.post('/login', loginLimiter, async (req, res) => {
    const username = (req.body.username || '').trim();
    const password = req.body.password || '';

    try {
        const [users] = await db.execute(
            `SELECT user_id, username, password_hash, role
             FROM users
             WHERE username = ?`,
            [username]
        );

        if (
            users.length === 0 ||
            !(await bcrypt.compare(password, users[0].password_hash))
        ) {
            return res.status(401).render('login', {
                error: 'Invalid username or password.'
            });
        }

        const user = users[0];

        req.session.regenerate((err) => {
            if (err) {
                console.error('Session error:', err.message);

                return res.status(500).send(
                    'Unable to start your session.'
                );
            }

            req.session.user = {
                userId: user.user_id,
                username: user.username,
                role: user.role
            };

            req.session.save((saveErr) => {
                if (saveErr) {
                    console.error(
                        'Session save error:',
                        saveErr.message
                    );

                    return res.status(500).send(
                        'Unable to save your session.'
                    );
                }

                return res.redirect('/home');
            });
        });
    } catch (error) {
        console.error('Login failed:', error.message);

        return res.status(500).render('login', {
            error: 'Unable to log in right now. Please try again.'
        });
    }
});

// ============================================
// DASHBOARD
// ============================================

app.get('/home', requireLogin, async (req, res) => {
    try {
        const [equipment] = await db.execute(
            `SELECT
                normalized_category AS category,
                SUM(quantity) AS total_quantity,
                COUNT(*) AS model_count
             FROM (
                SELECT
                    CASE
                        WHEN LOWER(TRIM(category)) = 'laptop' THEN 'Laptop'
                        WHEN LOWER(TRIM(category)) = 'monitor' THEN 'Monitor'
                        WHEN LOWER(TRIM(category)) = 'keyboard' THEN 'Keyboard'
                        WHEN LOWER(TRIM(category)) = 'mouse' THEN 'Mouse'
                        ELSE TRIM(category)
                    END AS normalized_category,
                    quantity
                FROM equipment
             ) AS equipment_categories
             GROUP BY normalized_category
             ORDER BY normalized_category`
        );

        const equipmentGroups = equipment.map(item => ({
            category: item.category,
            equipment_name: item.category,
            quantity: Number(item.total_quantity),
            model_count: Number(item.model_count),
            icon: equipmentIcons[item.category] || '📦'
        }));

        return res.render('dashboard', {
            username: req.session.user.username,
            role: req.session.user.role,
            equipment: equipmentGroups
        });

    } catch (error) {
        console.error('Failed to load equipment:', error);

        return res.status(500).send(
            'Unable to load equipment quantities.'
        );
    }
});

// ============================================
// INDIVIDUAL EQUIPMENT CATEGORY PAGES
// ============================================

app.get('/equipment/:category', requireLogin, async (req, res, next) => {

    if (req.params.category.trim().toLowerCase() === 'laptop') {
        return next();
    }

    const category = req.params.category.trim().toLowerCase();

    const allowedCategories = {
        laptop: 'Laptop',
        monitor: 'Monitor',
        keyboard: 'Keyboard',
        mouse: 'Mouse'
    };

    const categoryName = allowedCategories[category];

    if (!categoryName) {
        return res.status(404).send(
            'Equipment category not found.'
        );
    }

    try {
        const [equipment] = await db.execute(
            `SELECT
                equipment_id,
                equipment_name,
                category,
                brand,
                quantity,
                min_borrow_days,
                max_borrow_days
             FROM equipment
             WHERE LOWER(TRIM(category)) = LOWER(?)
             ORDER BY equipment_name`,
            [categoryName]
        );

        return res.render('equipment-category', {
            username: req.session.user.username,
            role: req.session.user.role,
            category: categoryName,
            categoryName: categoryName,
            icon: equipmentIcons[categoryName],
            equipment
        });

    } catch (error) {
        console.error(
            'Failed to load equipment category:',
            error.message
        );

        return res.status(500).send(
            'Unable to load this equipment category.'
        );
    }
});

// ============================================
// STUDENT EQUIPMENT PAGE
// ============================================

app.get('/equipment', requireLogin, async (req, res) => {
    if (req.session.user.role === 'admin') {
        return res.redirect('/admin');
    }

    try {
        const [equipment] = await db.execute(
            `SELECT
                equipment_id,
                equipment_name,
                category,
                brand,
                quantity,
                min_borrow_days,
                max_borrow_days
             FROM equipment
             ORDER BY category, equipment_name`
        );

        const equipmentWithIcons = equipment.map(item => ({
            ...item,
            icon: equipmentIcons[item.category] || '📦'
        }));

        return res.render('equipment', {
            username: req.session.user.username,
            equipment: equipmentWithIcons
        });
    } catch (error) {
        console.error('Failed to load equipment page:', error.message);

        return res.status(500).send(
            'Unable to load equipment.'
        );
    }
});

// ============================================
// STUDENT BORROWING REQUEST FEATURES
// ============================================

// Display borrowing request form
app.get('/request/:id', requireLogin, async (req, res) => {
    if (req.session.user.role !== 'student') {
        return res.redirect('/admin');
    }

    const equipmentId = Number(req.params.id);

    if (!Number.isInteger(equipmentId) || equipmentId <= 0) {
        return res.status(400).send('Invalid equipment ID.');
    }

    try {
        const [equipment] = await db.execute(
            `SELECT
                equipment_id,
                equipment_name,
                category,
                brand,
                quantity,
                min_borrow_days,
                max_borrow_days
             FROM equipment
             WHERE equipment_id = ?`,
            [equipmentId]
        );

        if (equipment.length === 0) {
            return res.status(404).send('Equipment item not found.');
        }

        return res.render('request', {
            username: req.session.user.username,
            equipment: equipment[0],
            error: null
        });
    } catch (error) {
        console.error('Failed to load request form:', error.message);

        return res.status(500).send(
            'Unable to load borrowing request form.'
        );
    }
});

// ============================================
// LAPTOP SELECTION PAGE
// ============================================

const laptopModels = {
    Dell: 'Dell 15',
    HP: 'HP Pavilion',
    Lenovo: 'Lenovo Gen 5'
};

app.get('/equipment/laptop',
    requireLogin,
    requireRole('student'),
    (req, res) => {
        return res.render('laptop', {
            username: req.session.user.username
        });
    }
);

// Laptop availability API
app.get('/api/laptop-stock',
    requireLogin,
    requireRole('student'),
    async (req, res) => {
        try {
            const [laptops] = await db.execute(
                `SELECT equipment_id,
                        equipment_name,
                        category,
                        brand,
                        quantity,
                        min_borrow_days,
                        max_borrow_days
                 FROM equipment
                 WHERE category = 'Laptop'
                 AND equipment_name IN (?, ?, ?)`,
                Object.values(laptopModels)
            );

            return res.json(laptops);

        } catch (error) {
            console.error(error);
            return res.status(500).json({
                message: 'Unable to load laptop stock.'
            });
        }
    }
);

// Connect to request form
app.get('/requestBorrow',
    requireLogin,
    requireRole('student'),
    async (req, res) => {

        const selectedModel = req.query.model;

        if (
            typeof selectedModel !== 'string' ||
            !Object.hasOwn(laptopModels, selectedModel)
        ) {
            return res.status(400).send(
                'Invalid laptop model selected.'
            );
        }

        try {
            const [rows] = await db.execute(
                `SELECT equipment_id,
                        equipment_name,
                        brand,
                        quantity,
                        min_borrow_days,
                        max_borrow_days
                 FROM equipment
                 WHERE category = 'Laptop'
                 AND equipment_name = ?`,
                [laptopModels[selectedModel]]
            );

            if (rows.length === 0) {
                return res.status(404).send(
                    'Laptop model not found.'
                );
            }

            return res.render('laptopRequest', {
                username: req.session.user.username,
                selectedModel,
                laptop: rows[0],
                error: null
            });

        } catch (error) {
            console.error(error);
            return res.status(500).send(
                'Unable to load laptop request page.'
            );
        }
    }
);

// ============================================
// SUBMIT A BORROWING REQUEST
// ============================================

app.post('/request/:id', requireLogin, async (req, res) => {
    if (req.session.user.role !== 'student') {
        return res.redirect('/admin');
    }

        const equipmentId = Number(req.params.id);
        const borrowDaysText = req.body.borrow_days;

        // NEW CODE
        const requestedQuantity = Number(req.body.quantity);

        const borrowDate =
            typeof req.body.borrowDate === 'string'
                ? req.body.borrowDate.trim()
                : '';

        const demoCardId = req.body.demo_card;

        const demoCardNumber =
            req.body.demo_card_number;

        const demoExpiry =
            typeof req.body.demo_expiry === 'string'
                ? req.body.demo_expiry.trim()
                : '';

        const demoRequestCode =
            typeof req.body.demo_request_code === 'string'
                ? req.body.demo_request_code.trim()
                : '';

        const demoCardholder =
            typeof req.body.demo_cardholder === 'string'
                ? req.body.demo_cardholder.trim()
                : '';

        // Debug: Check whether backend receives demo input
        console.log('Demo input received:', {
            referenceReceived: Boolean(demoCardNumber),
            expiryReceived: Boolean(demoExpiry),
            requestCodeReceived: Boolean(demoRequestCode)
        });

    if (!Number.isInteger(equipmentId) || equipmentId <= 0) {
        return res.status(400).send('Invalid equipment ID.');
    }

    if (
        typeof borrowDaysText !== 'string' ||
        !/^\d+$/.test(borrowDaysText)
    ) {
        return res.status(400).send('Invalid borrowing duration.');
    }


    // ============================================
    // FYP: FICTIONAL CARD NUMBER VALIDATION
    // ============================================

    // ============================================
    // FYP SYNTHETIC PAYMENT DATA VALIDATION
    // ============================================

    const digits =
        typeof demoCardNumber === 'string'
            ? demoCardNumber.replace(/\s/g, '')
            : '';

    const expectedLastFour = {
        visa_demo: '4242',
        mastercard_demo: '4444'
    };

    // Accept only fictional 16-digit references
    // beginning with 0000.

    if (
        !/^0000\d{12}$/.test(digits) ||
        !Object.hasOwn(expectedLastFour, demoCardId) ||
        !digits.endsWith(expectedLastFour[demoCardId])
    ) {
        return res.status(400).send(
            'Enter a fictional 16-digit reference starting with 0000 and ending with the selected demo card digits.'
        );
    }

    // Validate fictional expiry date.

    if (!/^(0[1-9]|1[0-2])\/\d{2}$/.test(demoExpiry)) {
        return res.status(400).send(
            'Invalid demo expiry date. Use MM/YY.'
        );
    }

    // Validate synthetic borrowing request code.

    if (!/^[0-9]{3}$/.test(demoRequestCode)) {
        return res.status(400).send(
            'Enter exactly 3 digits for the request code.'
        );
    }

    // Validate fictional cardholder name
    if (
        demoCardholder.length < 2 ||
        demoCardholder.length > 100
    ) {
        return res.status(400).send(
            'Demo cardholder name must be between 2 and 100 characters.'
        );
    }

    if (
        typeof demoCardId !== 'string' ||
        !Object.hasOwn(DEMO_CARDS, demoCardId)
    ) {
        return res.status(400).send(
            'Please select a valid demo payment card.'
        );
    }

    const borrowDays = Number(borrowDaysText);
    
    if (
        !Number.isInteger(requestedQuantity) ||
        requestedQuantity < 1 ||
        requestedQuantity > 3
    ) {
        return res.status(400).send(
            'Invalid borrowing quantity.'
        );
    }

    if (
        !Number.isInteger(borrowDays) ||
        borrowDays < 1 ||
        borrowDays > 14
    ) {
        return res.status(400).send(
            'Invalid borrowing duration.'
        );
    }

    const startDate = new Date(
        borrowDate + 'T00:00:00Z'
    );

    if (
        !/^\d{4}-\d{2}-\d{2}$/.test(borrowDate) ||
        Number.isNaN(startDate.getTime()) ||
        startDate.toISOString().slice(0, 10) !== borrowDate
    ) {
        return res.status(400).send(
            'Invalid borrowing date.'
        );
    }

    const today = new Intl.DateTimeFormat('sv-SE', {
        timeZone: 'Asia/Singapore',
        year: 'numeric',
        month: '2-digit',
        day: '2-digit'
    }).format(new Date());

    if (borrowDate < today) {
        return res.status(400).send(
            'Borrowing date cannot be in the past.'
        );
    }

    // Calculate the expected return date on the server.
    const endDate = new Date(startDate);

    endDate.setUTCDate(
        endDate.getUTCDate() + borrowDays
    );

    const expectedReturnDate =
        endDate.toISOString().slice(0, 10);

    try {
        const [equipment] = await db.execute(
            `SELECT
                equipment_id,
                equipment_name,
                quantity,
                min_borrow_days,
                max_borrow_days
             FROM equipment
             WHERE equipment_id = ?`,
            [equipmentId]
        );

        if (equipment.length === 0) {
            return res.status(404).send('Equipment item not found.');
        }

        const item = equipment[0];

        if (item.quantity < requestedQuantity) {
            return res.status(409).render('request', {
                username: req.session.user.username,
                equipment: item,
                error: 'This equipment is currently unavailable.'
            });
        }

        if (
            !Number.isInteger(borrowDays) ||
            borrowDays < item.min_borrow_days ||
            borrowDays > item.max_borrow_days
        ) {
            return res.status(400).render('request', {
                username: req.session.user.username,
                equipment: item,
                error: `Borrowing duration must be between ${item.min_borrow_days} and ${item.max_borrow_days} days.`
            });
        }

        console.log('Attempting to save borrowing request');

        await db.execute(
            `INSERT INTO borrowing_requests
            (
                user_id,
                equipment_id,
                borrow_days,
                status,
                demo_card_id,
                demo_cardholder,
                demo_card_reference,
                demo_expiry,
                demo_request_code
            )
            VALUES (?, ?, ?, 'pending', ?, ?, ?, ?, ?)`,
            [
                req.session.user.userId,
                equipmentId,
                borrowDays,
                demoCardId,
                demoCardholder,
                digits,
                demoExpiry,
                demoRequestCode
            ]
        );

        console.log('Borrowing request successfully saved');




       return res.redirect('/my-requests');

    } catch (error) {
        console.error('Failed to submit borrowing request:', error.message);

        return res.status(500).send(
            'Unable to submit borrowing request.'
        );
    }
});

// ============================================
// STUDENT: MY BORROWING REQUESTS
// ============================================

app.get('/my-requests', requireLogin, async (req, res) => {
    if (req.session.user.role !== 'student') {
        return res.redirect('/admin/requests');
    }

    try {
        const [requests] = await db.execute(
            `SELECT
                br.request_id,
                br.borrow_days,
                br.status,
                br.request_date,
                br.expected_return_date,
                br.actual_return_date,
                br.fine_amount,
                br.fine_status,
                e.equipment_name,
                e.category,
                e.brand
             FROM borrowing_requests br
             INNER JOIN equipment e
                ON br.equipment_id = e.equipment_id
             WHERE br.user_id = ?
             ORDER BY br.request_date DESC`,
            [req.session.user.userId]
        );

        return res.render('my-requests', {
            username: req.session.user.username,
            requests
        });

    } catch (error) {
        console.error('Failed to load student requests:', error.message);

        return res.status(500).send(
            'Unable to load your borrowing requests.'
        );
    }
});

// ============================================
// VULNERABLE: HORIZONTAL PRIVILEGE ESCALATION
// FOR AUTHORISED CAMPUS TECH DEMONSTRATION
// ============================================

app.get('/borrowRequests', requireLogin, async (req, res) => {

    const loggedInStudentId = req.session.user.userId;
    const username = req.session.user.username;

    // VULNERABILITY:
    // The student ID is controlled by the URL parameter.
    // No ownership verification is performed.
    // from existing /borrowRequests route
    const viewedStudentId = ENABLE_VULNERABLE_LAB
    ? (req.query.student_id || loggedInStudentId)
    : loggedInStudentId;

    const sql = `
        SELECT
            br.*,
            e.equipment_name,
            e.category,
            e.brand
        FROM borrowing_requests br
        JOIN equipment e
            ON br.equipment_id = e.equipment_id
        WHERE br.user_id = ?
        ORDER BY br.request_date DESC
    `;

    try {
        const [requests] = await db.execute(
            sql,
            [viewedStudentId]
        );

        return res.render('borrowRequest', {
            username: username,
            requests: requests,
            loggedInStudentId: loggedInStudentId,
            viewedStudentId: viewedStudentId
        });

    } catch (error) {
        console.error(
            'Error retrieving borrowing requests:',
            error.message
        );

        return res.status(500).send(
            'Unable to retrieve borrowing requests.'
        );
    }
});

 app.get('/request-code/:id', requireLogin, async (req, res) => {
    const requestId = Number(req.params.id);

    if (!Number.isSafeInteger(requestId) || requestId <= 0) {
        return res.status(400).send('Invalid request ID.');
    }

    try {
        const [rows] = await db.execute(
            `SELECT request_id, demo_request_code
             FROM borrowing_requests
             WHERE request_id = ?
             AND user_id = ?`,
            [requestId, req.session.user.userId]
        );

        if (rows.length === 0) {
            return res.status(404).send('Request not found.');
        }

        return res.json({
            request_id: rows[0].request_id,
            demo_payment: {
                cvv: rows[0].demo_request_code
            }
        });

    } catch (error) {
        return res.status(500).send('Unable to load request.');
    }
});

//============================================
//HORIZONTAL PRIVILEGE ESCALATION LAB
//Request ID Enumeration / IDOR

//Vulnerable:
  // /requests/1
  // /requests/2

//Only fictional payment fixtures are exposed.
//============================================

app.get('/requests/:id', requireLogin, async (req, res) => {

    if (req.session.user.role !== 'student') {
        return res.status(403).send(
            'Student account required.'
        );
    }

    const requestId = Number(req.params.id);

    if (
        !Number.isSafeInteger(requestId) ||
        requestId <= 0
    ) {
        return res.status(400).send(
            'Invalid request ID.'
        );
    }

    try {

        // Vulnerable mode intentionally omits
        // borrowing request ownership verification.

        const sql = `
            SELECT
                br.request_id,
                br.user_id,
                u.username,
                br.borrow_days,
                br.status,
                br.request_date,
                br.demo_card_id,
                br.demo_cardholder,
                br.demo_card_reference,
                br.demo_expiry,
                e.equipment_name,
                e.brand
            FROM borrowing_requests br
            JOIN users u
                ON br.user_id = u.user_id
            JOIN equipment e
                ON br.equipment_id = e.equipment_id
            WHERE br.request_id = ?
            ${
                ENABLE_VULNERABLE_LAB
                    ? ''
                    : 'AND br.user_id = ?'
            }
        `;

        const params = ENABLE_VULNERABLE_LAB
            ? [requestId]
            : [requestId, req.session.user.userId];

        const [rows] = await db.execute(sql, params);

        if (rows.length === 0) {
            return res.status(404).send(
                'Request not found.'
            );
        }


        const request = rows[0];

        // ============================================
        // HORIZONTAL PRIVILEGE ESCALATION DEMONSTRATION
        // ============================================

        // Resolve predefined fictional payment details.
        // No actual financial credentials are retrieved.
        const demoCard =
            DEMO_CARDS[request.demo_card_id] || null;

        // Retrieve student identity and borrowing details.
        const response = {
            request_id: request.request_id,
            user_id: request.user_id,
            username: request.username,
            equipment_name: request.equipment_name,
            brand: request.brand,
            borrow_days: request.borrow_days,
            status: request.status
        };

        // In vulnerable lab mode, include fictional
        // payment information for the selected request.

        if (
            ENABLE_VULNERABLE_LAB &&
            demoCard &&
            /^0000\d{12}$/.test(request.demo_card_reference)
        ) {
            response.demo_payment = {
                cardholder:
                    request.demo_cardholder ||
                    `Demo ${request.username}`,

                card_brand: demoCard.card_brand,
                card_reference: request.demo_card_reference,
                expiry: request.demo_expiry
            };
        }

        // Retrieve the synthetic code for the request owner only.
        if (ENABLE_VULNERABLE_LAB && response.demo_payment) {
            const [codeRows] = await db.execute(
                `SELECT demo_request_code
                FROM borrowing_requests
                WHERE request_id = ?
                AND user_id = ?`,
                [requestId, req.session.user.userId]
            );

            if (codeRows.length > 0) {
                response.demo_payment.cvv =
                    codeRows[0].demo_request_code;
            }
        }

        return res.json(response);


    } catch (error) {

        console.error(
            'Failed to load request details:',
            error.message
        );

        return res.status(500).send(
            'Unable to load request.'
        );
    }
});


// ============================================
// ADMIN BORROWING REQUEST MANAGEMENT
// ============================================

// VULNERABLE LAB: VERTICAL PRIVILEGE ESCALATION
// Deliberately omits the administrator role check.

app.get(
    '/admin/requests',
    requireLogin,
    adminAccessForLab,
    async (req, res) => {
        try {
            const [requests] = await db.execute(
                `SELECT
                    br.request_id,
                    br.borrow_days,
                    br.status,
                    br.request_date,
                    br.expected_return_date,
                    br.actual_return_date,
                    br.fine_amount,
                    br.fine_status,
                    u.username,
                    e.equipment_name,
                    e.category,
                    e.brand
                 FROM borrowing_requests br
                 INNER JOIN users u
                    ON br.user_id = u.user_id
                 INNER JOIN equipment e
                    ON br.equipment_id = e.equipment_id
                 ORDER BY
                    CASE
                        WHEN br.status = 'pending' THEN 0
                        ELSE 1
                    END,
                    br.request_date DESC`
            );

            return res.render('admin-requests', {
                username: req.session.user.username,
                requests
            });

        } catch (error) {
            console.error('Failed to load admin requests:', error.message);

            return res.status(500).send(
                'Unable to load borrowing requests.'
            );
        }
    }
);

// ============================================
// ADMIN: APPROVE A BORROWING REQUEST
// ============================================

app.post(
    '/admin/requests/:id/approve',
    requireLogin,
    requireRole('admin'),
    async (req, res) => {
        const requestId = Number(req.params.id);

        if (!Number.isInteger(requestId) || requestId <= 0) {
            return res.status(400).send('Invalid request ID.');
        }

        let connection;

        try {
            connection = await db.getConnection();

            await connection.beginTransaction();

            const [requests] = await connection.execute(
                `SELECT
                    request_id,
                    equipment_id,
                    quantity,
                    borrow_date,
                    borrow_days,
                    expected_return_date,
                    status
                FROM borrowing_requests
                 WHERE request_id = ?
                 FOR UPDATE`,
                [requestId]
            );

            if (requests.length === 0) {
                await connection.rollback();

                return res.status(404).send(
                    'Borrowing request not found.'
                );
            }

            const request = requests[0];

            if (request.status !== 'pending') {
                await connection.rollback();

                return res.status(409).send(
                    'This request has already been processed.'
                );
            }

            const borrowDays = Number(request.borrow_days);

            if (
                !Number.isInteger(borrowDays) ||
                borrowDays < 1 ||
                borrowDays > 14
            ) {
                await connection.rollback();

                return res.status(400).send(
                    'Invalid borrowing duration in database.'
                );
            }

            const [stockUpdate] = await connection.execute(
                `UPDATE equipment
                SET quantity = quantity - ?
                WHERE equipment_id = ?
                AND quantity >= ?`,
                [
                    request.quantity,
                    request.equipment_id,
                    request.quantity
                ]
            );

            if (stockUpdate.affectedRows !== 1) {
                await connection.rollback();

                return res.status(409).send(
                    'Cannot approve this request because the equipment is no longer available.'
                );
            }

            await connection.execute(
                `UPDATE borrowing_requests
                SET
                    status = 'approved',
                    approved_by = ?,
                    expected_return_date = COALESCE(
                        expected_return_date,
                        DATE_ADD(CURDATE(), INTERVAL ? DAY)
                    )
                WHERE request_id = ?
                AND status = 'pending'`,
                [
                    req.session.user.userId,
                    borrowDays,
                    requestId
                ]
            );

            await connection.commit();

            return res.redirect('/admin/requests');

        } catch (error) {
            if (connection) {
                await connection.rollback();
            }

            console.error('Failed to approve request:', error.message);

            return res.status(500).send(
                'Unable to approve borrowing request.'
            );

        } finally {
            if (connection) {
                connection.release();
            }
        }
    }
);

// ============================================
// ADMIN: REJECT A BORROWING REQUEST
// ============================================

app.post(
    '/admin/requests/:id/reject',
    requireLogin,
    requireRole('admin'),
    async (req, res) => {
        const requestId = Number(req.params.id);

        if (!Number.isInteger(requestId) || requestId <= 0) {
            return res.status(400).send('Invalid request ID.');
        }

        try {
            const [result] = await db.execute(
                `UPDATE borrowing_requests
                 SET status = 'rejected'
                 WHERE request_id = ?
                   AND status = 'pending'`,
                [requestId]
            );

            if (result.affectedRows === 0) {
                const [requests] = await db.execute(
                    `SELECT request_id
                     FROM borrowing_requests
                     WHERE request_id = ?`,
                    [requestId]
                );

                if (requests.length === 0) {
                    return res.status(404).send(
                        'Borrowing request not found.'
                    );
                }

                return res.status(409).send(
                    'This request has already been processed.'
                );
            }

            return res.redirect('/admin/requests');

        } catch (error) {
            console.error('Failed to reject request:', error.message);

            return res.status(500).send(
                'Unable to reject borrowing request.'
            );
        }
    }
);

// ============================================
// ADMIN: MARK BORROWED EQUIPMENT AS RETURNED
// ============================================

app.post(
    '/admin/requests/:id/return',
    requireLogin,
    requireRole('admin'),
    async (req, res) => {

        const requestId = Number(req.params.id);

        if (!Number.isInteger(requestId) || requestId <= 0) {
            return res.status(400).send('Invalid request ID.');
        }

        let connection;

        try {
            connection = await db.getConnection();

            await connection.beginTransaction();

            const [requests] = await connection.execute(
                `SELECT
                    request_id,
                    equipment_id,
                    quantity,
                    status,
                    expected_return_date
                 FROM borrowing_requests
                 WHERE request_id = ?
                 FOR UPDATE`,
                [requestId]
            );

            if (requests.length === 0) {
                await connection.rollback();

                return res.status(404).send(
                    'Borrowing request not found.'
                );
            }

            const request = requests[0];

            if (request.status !== 'approved') {
                await connection.rollback();

                return res.status(409).send(
                    'This borrowing request cannot be returned.'
                );
            }

            const [updateRequest] = await connection.execute(
                `UPDATE borrowing_requests
                 SET
                    actual_return_date = CURDATE(),
                    fine_amount = CASE
                        WHEN expected_return_date IS NULL THEN 0.00
                        ELSE GREATEST(
                            DATEDIFF(CURDATE(), expected_return_date),
                            0
                        ) * 5.00
                    END,
                    status = 'returned'
                 WHERE request_id = ?
                   AND status = 'approved'`,
                [requestId]
            );

            if (updateRequest.affectedRows !== 1) {
                throw new Error(
                    'Unable to update borrowing request.'
                );
            }

            const [updateEquipment] = await connection.execute(
                `UPDATE equipment
                SET quantity = quantity + ?
                WHERE equipment_id = ?`,
                [
                    request.quantity,
                    request.equipment_id
                ]
            );
                        if (updateEquipment.affectedRows !== 1) {
                throw new Error(
                    'Unable to update equipment quantity.'
                );
            }

            await connection.commit();

            return res.redirect('/admin/requests');

        } catch (error) {

            if (connection) {
                try {
                    await connection.rollback();
                } catch (rollbackError) {
                    console.error(
                        'Return transaction rollback failed:',
                        rollbackError.message
                    );
                }
            }

            console.error(
                'Equipment return error:',
                error.message
            );

            return res.status(500).send(
                'An error occurred while processing the equipment return.'
            );

        } finally {

            if (connection) {
                connection.release();
            }
        }
    }
);

// ============================================
// ADMIN: RECORD CASH FINE PAYMENT
// ============================================

app.post(
    '/admin/requests/:id/pay-fine',
    requireLogin,
    requireRole('admin'),
    async (req, res) => {

        const requestId = Number(req.params.id);

        if (!Number.isInteger(requestId) || requestId <= 0) {
            return res.status(400).send('Invalid request ID.');
        }

        let connection;

        try {
            connection = await db.getConnection();

            await connection.beginTransaction();

            const [requests] = await connection.execute(
                `SELECT
                    request_id,
                    status,
                    fine_amount,
                    fine_status
                 FROM borrowing_requests
                 WHERE request_id = ?
                 FOR UPDATE`,
                [requestId]
            );

            if (requests.length === 0) {
                await connection.rollback();

                return res.status(404).send(
                    'Borrowing request not found.'
                );
            }

            const request = requests[0];

            if (request.status !== 'returned') {
                await connection.rollback();

                return res.status(409).send(
                    'Fine payment can only be recorded after equipment has been returned.'
                );
            }

            if (Number(request.fine_amount) <= 0) {
                await connection.rollback();

                return res.status(409).send(
                    'There is no outstanding fine to pay.'
                );
            }

            if (request.fine_status === 'paid') {
                await connection.rollback();

                return res.status(409).send(
                    'This fine has already been paid.'
                );
            }

            const [paymentUpdate] = await connection.execute(
                `UPDATE borrowing_requests
                 SET
                    fine_status = 'paid',
                    cash_paid_at = NOW()
                 WHERE request_id = ?
                   AND status = 'returned'
                   AND fine_amount > 0
                   AND fine_status = 'unpaid'`,
                [requestId]
            );

            if (paymentUpdate.affectedRows !== 1) {
                throw new Error(
                    'Unable to update fine payment status.'
                );
            }

            await connection.commit();

            return res.redirect('/admin/requests');

        } catch (error) {

            if (connection) {
                try {
                    await connection.rollback();
                } catch (rollbackError) {
                    console.error(
                        'Payment rollback failed:',
                        rollbackError.message
                    );
                }
            }

            console.error(
                'Fine payment error:',
                error.message
            );

            return res.status(500).send(
                'An error occurred while recording the fine payment.'
            );

        } finally {

            if (connection) {
                connection.release();
            }
        }
    }
);

// ============================================
// ADMIN EQUIPMENT MANAGEMENT
// ============================================

// Admin-only page: manage equipment quantities
app.get(
    '/admin',
    requireLogin,
    adminAccessForLab,
    async (req, res) => {
        try {
            const [equipment] = await db.execute(
                `SELECT
                    equipment_id,
                    equipment_name,
                    category,
                    brand,
                    quantity,
                    min_borrow_days,
                    max_borrow_days
                 FROM equipment
                 ORDER BY category, equipment_name`
            );

            const equipmentWithIcons = equipment.map(item => ({
                ...item,
                icon: equipmentIcons[item.category] || '📦'
            }));

            return res.render('admin', {
                username: req.session.user.username,
                equipment: equipmentWithIcons
            });

        } catch (error) {
            console.error('Failed to load admin equipment:', error.message);

            return res.status(500).send(
                'Unable to load equipment quantities.'
            );
        }
    }
);

// Admin-only route to update equipment quantities
app.post(
    '/admin/equipment/:id/quantity',
    requireLogin,
    adminAccessForLab,
    async (req, res) => {
        const equipmentId = Number(req.params.id);
        const quantityText = req.body.quantity;

        if (!Number.isInteger(equipmentId) || equipmentId <= 0) {
            return res.status(400).send('Invalid equipment ID.');
        }

        if (
            typeof quantityText !== 'string' ||
            !/^\d+$/.test(quantityText)
        ) {
            return res.status(400).send(
                'Quantity must be a whole number of 0 or greater.'
            );
        }

        const quantity = Number(quantityText);

        if (!Number.isSafeInteger(quantity)) {
            return res.status(400).send('Invalid quantity.');
        }

        try {
            const [result] = await db.execute(
                `UPDATE equipment
                 SET quantity = ?
                 WHERE equipment_id = ?`,
                [quantity, equipmentId]
            );

            if (result.affectedRows === 0) {
                const [items] = await db.execute(
                    `SELECT equipment_id
                     FROM equipment
                     WHERE equipment_id = ?`,
                    [equipmentId]
                );

                if (items.length === 0) {
                    return res.status(404).send(
                        'Equipment item not found.'
                    );
                }
            }

            return res.redirect('/home');

        } catch (error) {
            console.error(
                'Failed to update equipment quantity:',
                error.message
            );

            return res.status(500).send(
                'Unable to update equipment quantity.'
            );
        }
    }
);

// ============================================
// LOGOUT
// ============================================

app.post('/logout', requireLogin, (req, res) => {
    req.session.destroy((err) => {
        if (err) {
            console.error('Logout failed:', err.message);

            return res.status(500).send('Unable to log out.');
        }

        res.clearCookie('campustech.sid');
        return res.redirect('/');
    });
});

// ============================================
// TEST MYSQL CONNECTION
// ============================================

app.get('/test-db', async (req, res) => {
    try {
        const [rows] = await db.query(
            'SELECT DATABASE() AS databaseName'
        );

        return res.send(
            `Connected successfully to: ${rows[0].databaseName}`
        );

    } catch (error) {
        console.error('Database connection failed:', error.message);

        return res.status(500).send(
            'Database connection failed. Check the VS Code terminal.'
        );
    }
});

// ============================================
// START SERVER
// ============================================

app.listen(PORT, () => {
    console.log(
        `CampusTech is running at http://localhost:${PORT}`
    );
});