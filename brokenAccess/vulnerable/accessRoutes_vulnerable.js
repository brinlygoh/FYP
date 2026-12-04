router.get('/admin/requests', (req, res) => {

    // Check whether the user is logged in
    if (!req.session.userId) {
        return res.redirect('/');
    }

    // Retrieve all equipment requests
    db.execute(
        'SELECT * FROM requests'
    )
    .then(([rows]) => {

        res.json(rows);

    })
    .catch(error => {
        console.error(error);
        res.sendStatus(500);
    });

});