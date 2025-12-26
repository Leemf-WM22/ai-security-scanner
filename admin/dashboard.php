<?php
/**
 * Admin Dashboard Page
 */

if (!defined('ABSPATH')) {
    exit;
}
?>

<div class="wrap ai-security-scanner-wrap">
    <h1><?php echo esc_html__('AI Security Scanner Dashboard', 'ai-security-scanner'); ?></h1>
    
    <div class="ai-security-dashboard">
        <!-- Scan Controls -->
        <div class="ai-security-card">
            <h2><?php echo esc_html__('Security Scan', 'ai-security-scanner'); ?></h2>
            <p><?php echo esc_html__('Run a comprehensive AI-powered security scan of your WordPress site.', 'ai-security-scanner'); ?></p>
            
            <button id="start-scan-btn" class="button button-primary button-large">
                <span class="dashicons dashicons-shield-alt"></span>
                <?php echo esc_html__('Start Security Scan', 'ai-security-scanner'); ?>
            </button>
            
            <div id="scan-progress" class="scan-progress" style="display: none;">
                <div class="progress-bar">
                    <div class="progress-fill" style="width: 0%"></div>
                </div>
                <p class="progress-message"><?php echo esc_html__('Initializing scan...', 'ai-security-scanner'); ?></p>
            </div>
        </div>
        
        <!-- Latest Scan Results -->
        <div class="ai-security-card">
            <h2><?php echo esc_html__('Latest Scan Results', 'ai-security-scanner'); ?></h2>
            <div id="latest-scan-results">
                <p class="no-scans"><?php echo esc_html__('No scans available. Run your first scan to get started.', 'ai-security-scanner'); ?></p>
            </div>
        </div>
        
        <!-- Quick Stats -->
        <div class="ai-security-stats">
            <div class="stat-card critical">
                <div class="stat-icon">⚠️</div>
                <div class="stat-content">
                    <h3 id="critical-count">0</h3>
                    <p><?php echo esc_html__('Critical', 'ai-security-scanner'); ?></p>
                </div>
            </div>
            
            <div class="stat-card high">
                <div class="stat-icon">🔴</div>
                <div class="stat-content">
                    <h3 id="high-count">0</h3>
                    <p><?php echo esc_html__('High', 'ai-security-scanner'); ?></p>
                </div>
            </div>
            
            <div class="stat-card medium">
                <div class="stat-icon">🟡</div>
                <div class="stat-content">
                    <h3 id="medium-count">0</h3>
                    <p><?php echo esc_html__('Medium', 'ai-security-scanner'); ?></p>
                </div>
            </div>
            
            <div class="stat-card low">
                <div class="stat-icon">🟢</div>
                <div class="stat-content">
                    <h3 id="low-count">0</h3>
                    <p><?php echo esc_html__('Low', 'ai-security-scanner'); ?></p>
                </div>
            </div>
        </div>
        
        <!-- AI Recommendations -->
        <div class="ai-security-card" id="ai-recommendations-card" style="display: none;">
            <h2><?php echo esc_html__('AI-Generated Recommendations', 'ai-security-scanner'); ?></h2>
            <div id="ai-recommendations-content"></div>
        </div>
        
        <!-- AI Security Assistant (Chatbot) -->
        <div class="ai-security-card ai-chat-card">
            <h2><?php echo esc_html__('AI Security Assistant', 'ai-security-scanner'); ?></h2>
            <p><?php echo esc_html__('Ask questions about your security scan results.', 'ai-security-scanner'); ?></p>
            
            <div class="ai-chat-container">
                <div id="ai-chat-messages" class="ai-chat-messages">
                    <div class="ai-chat-message ai">
                        <div class="message-content">
                            <?php echo esc_html__('Hello! I am Sentinel AI. How can I help you secure your WordPress site today?', 'ai-security-scanner'); ?>
                        </div>
                    </div>
                </div>
                
                <div class="ai-chat-input-area">
                    <input type="text" id="ai-chat-input" placeholder="<?php echo esc_attr__('Type your question here...', 'ai-security-scanner'); ?>">
                    <button id="ai-chat-send" class="button button-primary">
                        <span class="dashicons dashicons-arrow-right-alt2"></span>
                    </button>
                </div>
            </div>
        </div>
    </div>
</div>
