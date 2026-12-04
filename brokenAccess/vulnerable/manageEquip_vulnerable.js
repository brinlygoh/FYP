// VULNERABLE CODE

router.post('/admin/equipment/:id/quantity', async (req, res) => {

    // Check whether user is logged in
    if (!req.session.user) {
        return res.redirect('/');
    }

    // Get equipment ID
    const equipmentId = req.params.id;

    // Get new quantity
    const quantity = req.body.quantity;

    try {

        // Update equipment quantity
        await db.execute(

            `UPDATE equipment
             SET quantity = ?
             WHERE equipment_id = ?`,

            [quantity, equipmentId]

        );

        res.send('Equipment updated successfully');

    } catch (error) {

        console.error(error);
        res.sendStatus(500);

    }

});