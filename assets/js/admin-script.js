/**
 * AI Security Scanner Admin JavaScript
 */

(function ($) {
    'use strict';

    let currentScanId = null;
    let scanCheckInterval = null;

    $(document).ready(function () {
        // Initialize based on current page
        const currentPage = new URLSearchParams(window.location.search).get('page');

        if (currentPage === 'ai-security-scanner') {
            initDashboard();
        } else if (currentPage === 'ai-security-reports') {
            initReports();
        } else if (currentPage === 'ai-security-settings') {
            initSettings();
        }
    });

    /**
     * Initialize Dashboard
     */
    function initDashboard() {
        // Start scan button
        $('#start-scan-btn').on('click', function () {
            startScan();
        });

        // Load latest scan on page load
        loadLatestScan();

        // Initialize Chat
        initChat();
    }

    /**
     * Initialize Chat
     */
    function initChat() {
        const $input = $('#ai-chat-input');
        const $sendBtn = $('#ai-chat-send');

        // Send on button click
        $sendBtn.on('click', function () {
            const message = $input.val().trim();
            if (message) {
                sendChatMessage(message);
                $input.val('');
            }
        });

        // Send on Enter key
        $input.on('keypress', function (e) {
            if (e.which === 13) {
                const message = $(this).val().trim();
                if (message) {
                    sendChatMessage(message);
                    $(this).val('');
                }
            }
        });
    }

    /**
     * Send Chat Message
     */
    function sendChatMessage(message) {
        const $messages = $('#ai-chat-messages');
        const $input = $('#ai-chat-input');
        const $sendBtn = $('#ai-chat-send');

        // Disable input
        $input.prop('disabled', true);
        $sendBtn.prop('disabled', true);

        // Append user message
        appendChatMessage(message, 'user');

        // Show typing indicator
        const $typing = $('<div class="ai-chat-message ai typing"><div class="message-content">Sentinel AI is typing...</div></div>');
        $messages.append($typing);
        $messages.scrollTop($messages[0].scrollHeight);

        // Send to backend
        $.ajax({
            url: aiSecurityScanner.ajaxUrl,
            type: 'POST',
            data: {
                action: 'ai_security_chat',
                nonce: aiSecurityScanner.nonce,
                message: message,
                scan_id: currentScanId
            },
            success: function (response) {
                $typing.remove();

                if (response.success) {
                    appendChatMessage(response.data.response, 'ai');
                } else {
                    appendChatMessage('Sorry, I encountered an error. Please try again.', 'ai');
                }
            },
            error: function () {
                $typing.remove();
                appendChatMessage('Network error. Please check your connection.', 'ai');
            },
            complete: function () {
                $input.prop('disabled', false);
                $sendBtn.prop('disabled', false);
                $input.focus();
            }
        });
    }

    /**
     * Append Chat Message
     */
    function appendChatMessage(text, sender) {
        const $messages = $('#ai-chat-messages');
        const $msgDiv = $('<div class="ai-chat-message ' + sender + '"></div>');
        const $contentDiv = $('<div class="message-content"></div>').text(text);

        $msgDiv.append($contentDiv);
        $messages.append($msgDiv);
        $messages.scrollTop($messages[0].scrollHeight);
    }

    /**
     * Start Security Scan
     */
    function startScan() {
        const $btn = $('#start-scan-btn');
        const $progress = $('#scan-progress');

        // Disable button
        $btn.prop('disabled', true).text('Starting scan...');

        // Show progress
        $progress.show();
        updateProgress(0, 'Initializing scan...');

        // Make AJAX request
        $.ajax({
            url: aiSecurityScanner.ajaxUrl,
            type: 'POST',
            data: {
                action: 'ai_security_start_scan',
                nonce: aiSecurityScanner.nonce
            },
            success: function (response) {
                if (response.success) {
                    currentScanId = response.data.scan_id;
                    showNotice('Scan started successfully!', 'success');

                    // Start polling for status
                    pollScanStatus();
                } else {
                    showNotice('Failed to start scan: ' + response.data.message, 'error');
                    resetScanUI();
                }
            },
            error: function (xhr, status, error) {
                showNotice('Error starting scan: ' + error, 'error');
                resetScanUI();
            }
        });
    }

    /**
     * Poll Scan Status
     */
    function pollScanStatus() {
        scanCheckInterval = setInterval(function () {
            $.ajax({
                url: aiSecurityScanner.ajaxUrl,
                type: 'POST',
                data: {
                    action: 'ai_security_get_scan_status',
                    nonce: aiSecurityScanner.nonce,
                    scan_id: currentScanId
                },
                success: function (response) {
                    if (response.success) {
                        const data = response.data;
                        updateProgress(data.progress, data.message);

                        if (data.status === 'completed') {
                            clearInterval(scanCheckInterval);
                            handleScanComplete(data.result);
                        } else if (data.status === 'failed') {
                            clearInterval(scanCheckInterval);
                            showNotice('Scan failed: ' + data.message, 'error');
                            resetScanUI();
                        }
                    }
                }
            });
        }, 2000); // Poll every 2 seconds
    }

    /**
     * Update Progress Bar
     */
    function updateProgress(percent, message) {
        $('.progress-fill').css('width', percent + '%');
        $('.progress-message').text(message);
    }

    /**
     * Handle Scan Complete
     */
    function handleScanComplete(result) {
        showNotice('Scan completed successfully!', 'success');

        // Update stats
        $('#critical-count').text(result.critical_count);
        $('#high-count').text(result.high_count);
        $('#medium-count').text(result.medium_count);
        $('#low-count').text(result.low_count);

        // Show AI recommendations
        if (result.ai_recommendations) {
            $('#ai-recommendations-content').text(result.ai_recommendations);
            $('#ai-recommendations-card').show();
        }

        // Display scan summary
        displayScanSummary(result);

        // Reset UI
        setTimeout(resetScanUI, 2000);
    }

    /**
     * Display Scan Summary
     */
    function displayScanSummary(result) {
        const $container = $('#latest-scan-results');

        let html = '<div class="scan-result-summary">';
        html += '<h3>Scan Completed: ' + new Date(result.started_at).toLocaleString() + '</h3>';
        html += '<p><strong>Total Vulnerabilities:</strong> ' + result.total_vulnerabilities + '</p>';

        if (result.scan_summary) {
            html += '<p><strong>Summary:</strong> ' + result.scan_summary + '</p>';
        }

        html += '<div style="margin-top: 12px;">';
        if (result.critical_count > 0) {
            html += '<span class="severity-badge critical">' + result.critical_count + ' Critical</span>';
        }
        if (result.high_count > 0) {
            html += '<span class="severity-badge high">' + result.high_count + ' High</span>';
        }
        if (result.medium_count > 0) {
            html += '<span class="severity-badge medium">' + result.medium_count + ' Medium</span>';
        }
        if (result.low_count > 0) {
            html += '<span class="severity-badge low">' + result.low_count + ' Low</span>';
        }
        html += '</div>';
        html += '</div>';

        $container.html(html);
    }

    /**
     * Reset Scan UI
     */
    function resetScanUI() {
        $('#start-scan-btn').prop('disabled', false).html('<span class="dashicons dashicons-shield-alt"></span> Start Security Scan');
        $('#scan-progress').hide();
        updateProgress(0, 'Initializing scan...');
    }

    /**
     * Load Latest Scan
     */
    function loadLatestScan() {
        $.ajax({
            url: aiSecurityScanner.ajaxUrl,
            type: 'POST',
            data: {
                action: 'ai_security_get_reports',
                nonce: aiSecurityScanner.nonce
            },
            success: function (response) {
                if (response.success && response.data.length > 0) {
                    const latest = response.data[0];

                    // Update stats
                    $('#critical-count').text(latest.critical_count);
                    $('#high-count').text(latest.high_count);
                    $('#medium-count').text(latest.medium_count);
                    $('#low-count').text(latest.low_count);
                }
            }
        });
    }

    /**
     * Initialize Reports Page
     */
    function initReports() {
        loadReports();

        $('#refresh-reports-btn').on('click', function () {
            loadReports();
        });

        // Close modal
        $('.close-modal').on('click', function () {
            $('#report-detail-modal').hide();
        });

        // Export buttons
        $('#export-pdf-btn').on('click', function () {
            exportReport('pdf');
        });

        $('#export-csv-btn').on('click', function () {
            exportReport('csv');
        });

        $('#analyze-report-btn').on('click', function () {
            analyzeReport();
        });
    }

    /**
     * Analyze Report
     */
    function analyzeReport() {
        if (!currentScanId) return;

        const $btn = $('#analyze-report-btn');
        const $content = $('#modal-report-content');

        $btn.prop('disabled', true).text('Analyzing...');

        $.ajax({
            url: aiSecurityScanner.ajaxUrl,
            type: 'POST',
            data: {
                action: 'ai_security_analyze_report',
                nonce: aiSecurityScanner.nonce,
                report_id: currentScanId
            },
            success: function (response) {
                if (response.success) {
                    displayReportDetail(response.data);
                    showNotice('Report analyzed successfully!', 'success');
                } else {
                    showNotice('Analysis failed: ' + response.data.message, 'error');
                }
            },
            error: function () {
                showNotice('Error analyzing report.', 'error');
            },
            complete: function () {
                $btn.prop('disabled', false).html('<span class="dashicons dashicons-superhero"></span> Analyze with AI');
            }
        });
    }

    /**
     * Load Reports
     */
    function loadReports() {
        const $container = $('#reports-list');
        $container.html('<p class="loading">Loading reports...</p>');

        $.ajax({
            url: aiSecurityScanner.ajaxUrl,
            type: 'POST',
            data: {
                action: 'ai_security_get_reports',
                nonce: aiSecurityScanner.nonce
            },
            success: function (response) {
                if (response.success) {
                    displayReports(response.data);
                } else {
                    $container.html('<p>Failed to load reports.</p>');
                }
            },
            error: function () {
                $container.html('<p>Error loading reports.</p>');
            }
        });
    }

    /**
     * Display Reports
     */
    function displayReports(reports) {
        const $container = $('#reports-list');

        if (reports.length === 0) {
            $container.html('<p class="no-scans">No reports available.</p>');
            return;
        }

        let html = '<table class="widefat"><thead><tr>';
        html += '<th>Date</th>';
        html += '<th>Site URL</th>';
        html += '<th>Total Issues</th>';
        html += '<th>Critical</th>';
        html += '<th>High</th>';
        html += '<th>Status</th>';
        html += '<th>Actions</th>';
        html += '</tr></thead><tbody>';

        reports.forEach(function (report) {
            html += '<tr>';
            html += '<td>' + new Date(report.created_at).toLocaleString() + '</td>';
            html += '<td>' + report.site_url + '</td>';
            html += '<td>' + report.total_vulnerabilities + '</td>';
            html += '<td><span class="severity-badge critical">' + report.critical_count + '</span></td>';
            html += '<td><span class="severity-badge high">' + report.high_count + '</span></td>';
            html += '<td>' + report.status + '</td>';
            html += '<td><a href="#" class="view-report-btn button button-small" data-report-id="' + report.report_id + '">View Details</a></td>';
            html += '</tr>';
        });

        html += '</tbody></table>';
        $container.html(html);

        // Attach click handlers
        $('.view-report-btn').on('click', function (e) {
            e.preventDefault();
            const reportId = $(this).data('report-id');
            viewReportDetail(reportId);
        });
    }

    /**
     * View Report Detail
     */
    function viewReportDetail(reportId) {
        currentScanId = reportId;
        const $modal = $('#report-detail-modal');
        const $content = $('#modal-report-content');

        $content.html('<p class="loading">Loading report details...</p>');
        $modal.show();

        // Get API URL
        const apiUrl = aiSecurityScanner.apiUrl || 'http://localhost:8000';

        // Fetch report detail from backend
        $.get(apiUrl + '/api/reports/detail/' + reportId)
            .done(function (data) {
                displayReportDetail(data);
            })
            .fail(function () {
                $content.html('<p>Error loading report details.</p>');
            });
    }

    /**
     * Display Report Detail
     */
    function displayReportDetail(report) {
        const $content = $('#modal-report-content');

        let html = '<div class="report-detail">';
        html += '<p><strong>Site:</strong> ' + report.site_url + '</p>';
        html += '<p><strong>WordPress Version:</strong> ' + report.wp_version + '</p>';
        html += '<p><strong>Scan Date:</strong> ' + new Date(report.started_at).toLocaleString() + '</p>';
        html += '<p><strong>Total Vulnerabilities:</strong> ' + report.total_vulnerabilities + '</p>';

        if (report.scan_summary) {
            html += '<div class="ai-security-notice info">';
            html += '<strong>AI Summary:</strong><br>' + report.scan_summary;
            html += '</div>';
        }

        if (report.vulnerabilities && report.vulnerabilities.length > 0) {
            html += '<h3>Vulnerabilities</h3>';
            report.vulnerabilities.forEach(function (vuln) {
                html += '<div class="vulnerability-item">';
                html += '<h4>';
                html += '<span class="severity-badge ' + vuln.severity + '">' + vuln.severity + '</span>';
                html += vuln.title;
                html += '</h4>';
                html += '<p><strong>Type:</strong> ' + vuln.type + '</p>';
                html += '<p><strong>Component:</strong> ' + vuln.affected_component + '</p>';
                html += '<p>' + vuln.description + '</p>';
                html += '<div class="recommendation"><strong>Recommendation:</strong> ' + vuln.recommendation + '</div>';
                html += '</div>';
            });
        }

        html += '</div>';
        $content.html(html);
    }

    /**
     * Export Report
     */
    function exportReport(format) {
        if (!currentScanId) return;

        const apiUrl = aiSecurityScanner.apiUrl || 'http://localhost:8000';
        const url = apiUrl + '/api/reports/export/' + currentScanId + '/' + format;

        window.open(url, '_blank');
    }

    /**
     * Initialize Settings Page
     */
    function initSettings() {
        $('#settings-form').on('submit', function (e) {
            e.preventDefault();
            saveSettings();
        });

        $('#test-connection-btn').on('click', function () {
            testConnection();
        });
    }

    /**
     * Save Settings
     */
    function saveSettings() {
        const apiUrl = $('#api_url').val();

        $.ajax({
            url: aiSecurityScanner.ajaxUrl,
            type: 'POST',
            data: {
                action: 'ai_security_save_settings',
                nonce: aiSecurityScanner.nonce,
                api_url: apiUrl
            },
            success: function (response) {
                if (response.success) {
                    showNotice('Settings saved successfully!', 'success');
                } else {
                    showNotice('Failed to save settings.', 'error');
                }
            },
            error: function () {
                showNotice('Error saving settings.', 'error');
            }
        });
    }

    /**
     * Test Connection
     */
    function testConnection() {
        const $status = $('#api-status');

        // Use input value if available (settings page), otherwise use global config
        let apiUrl = $('#api_url').val();
        if (!apiUrl) {
            apiUrl = aiSecurityScanner.apiUrl;
        }

        // Get API URL from WordPress settings via AJAX first
        $.ajax({
            url: aiSecurityScanner.ajaxUrl,
            type: 'POST',
            data: {
                action: 'ai_security_get_api_url',
                nonce: aiSecurityScanner.nonce
            },
            success: function (response) {
                if (response.success && response.data.api_url) {
                    const apiUrl = response.data.api_url;
                    $status.html('<span class="loading">Testing connection...</span>');

                    // Test the health endpoint
                    $.ajax({
                        url: apiUrl + '/health',
                        type: 'GET',
                        timeout: 5000,
                        success: function (data) {
                            if (data.status === 'healthy') {
                                $status.html('<span class="ai-security-notice success" style="display:inline-block;padding:4px 12px;margin:0;">✓ Connected (Database: ' + data.database + ')</span>');
                            } else {
                                $status.html('<span class="ai-security-notice error" style="display:inline-block;padding:4px 12px;margin:0;">✗ Connection failed</span>');
                            }
                        },
                        error: function (xhr, status, error) {
                            let errorMsg = 'Cannot reach API';
                            if (status === 'timeout') {
                                errorMsg = 'Connection timeout';
                            } else if (xhr.status === 0) {
                                errorMsg = 'Cannot connect - Check if backend is running';
                            }
                            $status.html('<span class="ai-security-notice error" style="display:inline-block;padding:4px 12px;margin:0;">✗ ' + errorMsg + '</span>');
                        }
                    });
                } else {
                    $status.html('<span class="ai-security-notice error" style="display:inline-block;padding:4px 12px;margin:0;">✗ API URL not configured</span>');
                }
            },
            error: function () {
                $status.html('<span class="ai-security-notice error" style="display:inline-block;padding:4px 12px;margin:0;">✗ Error getting API URL</span>');
            }
        });
    }

    /**
     * Show Notice
     */
    function showNotice(message, type) {
        const $notice = $('<div class="ai-security-notice ' + type + '">' + message + '</div>');
        $('.ai-security-scanner-wrap h1').after($notice);

        setTimeout(function () {
            $notice.fadeOut(function () {
                $(this).remove();
            });
        }, 5000);
    }

})(jQuery);
