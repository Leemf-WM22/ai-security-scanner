<?php
/**
 * Reports Page
 */

if (!defined('ABSPATH')) {
    exit;
}
?>

<div class="wrap ai-security-scanner-wrap">
    <h1><?php echo esc_html__('Security Reports', 'ai-security-scanner'); ?></h1>
    
    <div class="ai-security-reports">
        <div class="ai-security-card">
            <div class="reports-header">
                <h2><?php echo esc_html__('Scan History', 'ai-security-scanner'); ?></h2>
                <button id="refresh-reports-btn" class="button">
                    <span class="dashicons dashicons-update"></span>
                    <?php echo esc_html__('Refresh', 'ai-security-scanner'); ?>
                </button>
            </div>
            
            <div id="reports-list">
                <p class="loading"><?php echo esc_html__('Loading reports...', 'ai-security-scanner'); ?></p>
            </div>
        </div>
        
        <!-- Report Detail Modal -->
        <div id="report-detail-modal" class="ai-security-modal" style="display: none;">
            <div class="modal-content">
                <span class="close-modal">&times;</span>
                <h2 id="modal-report-title"><?php echo esc_html__('Scan Report Details', 'ai-security-scanner'); ?></h2>
                <div id="modal-report-content"></div>
                <div class="modal-actions">
                    <button id="export-pdf-btn" class="button button-primary">
                        <span class="dashicons dashicons-pdf"></span>
                        <?php echo esc_html__('Export PDF', 'ai-security-scanner'); ?>
                    </button>
                    <button id="analyze-report-btn" class="button button-secondary">
                        <span class="dashicons dashicons-superhero"></span>
                        <?php echo esc_html__('Analyze with AI', 'ai-security-scanner'); ?>
                    </button>
                    <button id="export-csv-btn" class="button">
                        <span class="dashicons dashicons-media-spreadsheet"></span>
                        <?php echo esc_html__('Export CSV', 'ai-security-scanner'); ?>
                    </button>
                </div>
            </div>
        </div>
    </div>
</div>
