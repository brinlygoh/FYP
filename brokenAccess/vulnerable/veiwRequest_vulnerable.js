// VULNERABLE CODE

router.get('/requests/:id', async (req, res) => {

    // Check login
    if (!req.session.user) {
        return res.redirect('/');
    }

    // Get request ID from URL
    const requestId = req.params.id;

    try {

        // Retrieve request using only request ID
        const [rows] = await db.execute(
            'SELECT * FROM requests WHERE request_id = ?',
            [requestId]
        );

        if (rows.length === 0) {
            return res.sendStatus(404);
        }

        // Return equipment request
        res.json(rows[0]);

    } catch (error) {

        console.error(error);
        res.sendStatus(500);

    }

});