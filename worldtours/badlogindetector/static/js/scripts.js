document.addEventListener('DOMContentLoaded', function() {
    // Get the form element
    const form = document.getElementById('tourForm');
    alert("Hello, A new Ticket has been created!!"); // Debugging alert to check if the script is running

    // Add an event listener for form submission
    form.addEventListener('submit', function(event) {
        event.preventDefault(); // Prevent the default form submission
    });
});