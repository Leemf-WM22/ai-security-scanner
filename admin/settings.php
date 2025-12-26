<?php
/**
 * Settings Page
 */

if (!defined('ABSPATH')) {
    exit;
}

$api_url = get_option('ai_security_scanner_api_url', 'http://localhost:8000');
?>

<div class="wrap ai-security-scanner-wrap">
    <h1><?php echo esc_html__('Security Scanner Settings', 'ai-security-scanner'); ?></h1>
    
    <div class="ai-security-settings">
        <div class="ai-security-card">
            <h2><?php echo esc_html__('API Configuration', 'ai-security-scanner'); ?></h2>
            <form id="settings-form">
                <table class="form-table">
                    <tr>
                        <th scope="row">
                            <label for="api_url"><?php echo esc_html__('FastAPI Backend URL', 'ai-security-scanner'); ?></label>
                        </th>
                        <td>
                            <input type="url" id="api_url" name="api_url" value="<?php echo esc_attr($api_url); ?>" class="regular-text" required>
                            <p class="description"><?php echo esc_html__('Enter the URL of your FastAPI backend server (e.g., http://localhost:8000)', 'ai-security-scanner'); ?></p>
                        </td>
                    </tr>
                </table>
                
                <p class="submit">
                    <button type="submit" class="button button-primary">
                        <?php echo esc_html__('Save Settings', 'ai-security-scanner'); ?>
                    </button>
                </p>
            </form>
        </div>
        
        <div class="ai-security-card">
            <h2><?php echo esc_html__('System Status', 'ai-security-scanner'); ?></h2>
            <table class="widefat">
                <tbody>
                    <tr>
                        <td><strong><?php echo esc_html__('Plugin Version', 'ai-security-scanner'); ?></strong></td>
                        <td><?php echo AI_SECURITY_SCANNER_VERSION; ?></td>
                    </tr>
                    <tr>
                        <td><strong><?php echo esc_html__('WordPress Version', 'ai-security-scanner'); ?></strong></td>
                        <td><?php echo get_bloginfo('version'); ?></td>
                    </tr>
                    <tr>
                        <td><strong><?php echo esc_html__('API Connection', 'ai-security-scanner'); ?></strong></td>
                        <td id="api-status">
                            <button id="test-connection-btn" class="button button-small">
                                <?php echo esc_html__('Test Connection', 'ai-security-scanner'); ?>
                            </button>
                        </td>
                    </tr>
                </tbody>
            </table>
        </div>
        
        <div class="ai-security-card">
            <h2><?php echo esc_html__('Setup Instructions', 'ai-security-scanner'); ?></h2>
            <ol>
                <li><?php echo esc_html__('Ensure MongoDB is running and accessible', 'ai-security-scanner'); ?></li>
                <li><?php echo esc_html__('Configure your .env file in the backend directory with your Gemini API key and MongoDB connection', 'ai-security-scanner'); ?></li>
                <li><?php echo esc_html__('Start the FastAPI backend server using: cd backend && source venv/bin/activate && uvicorn main:app --reload', 'ai-security-scanner'); ?></li>
                <li><?php echo esc_html__('Enter the FastAPI backend URL above and save settings', 'ai-security-scanner'); ?></li>
                <li><?php echo esc_html__('Test the connection to ensure everything is working', 'ai-security-scanner'); ?></li>
            </ol>
        </div>
    </div>
</div>
