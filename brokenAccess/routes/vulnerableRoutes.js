const express = require('express');
const router = express.Router();
const db = require('../../web/config/db');

router.get('/admin/requests', (req, res) => {

    // Check whether the user is logged in
    if (!req.session.user) {
        return res.redirect('/');
    }

    // Retrieve all equipment requests
        db.execute('SELECT * FROM borrowing_requests')
        .then(([rows]) => {
            res.json(rows);
        })
        .catch(error => {
            console.error(error);
            res.sendStatus(500);
        });

});

module.exports = router;