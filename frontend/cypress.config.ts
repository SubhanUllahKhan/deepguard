import { defineConfig } from "cypress";

export default defineConfig({
    e2e: {
        baseUrl: "http://localhost:3000",
        setupNodeEvents(on, config) {
            // implement node event listeners here
        },
        supportFile: false, // Disabling support file for simplicity initially
        specPattern: "cypress/e2e/**/*.cy.{js,jsx,ts,tsx}",
        video: false,
        screenshotOnRunFailure: true,
    },
});
