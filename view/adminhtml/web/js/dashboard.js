define(['jquery'], function ($) {
    'use strict';

    return function (config, element) {
        var $root = $(element);
        var $toast = $root.find('[data-role="ls-toast"]');
        var toastTimer = null;

        function showToast(message, tone) {
            if (toastTimer !== null) {
                window.clearTimeout(toastTimer);
            }

            $toast
                .removeClass('ls-toast-pass ls-toast-fail ls-toast-info')
                .addClass('ls-toast-' + (tone || 'info'))
                .text(message)
                .removeAttr('hidden');

            toastTimer = window.setTimeout(function () {
                $toast.attr('hidden', 'hidden');
            }, 6000);
        }

        function copyTextToClipboard(text) {
            if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
                return navigator.clipboard.writeText(text);
            }

            return new Promise(function (resolve, reject) {
                var textarea = document.createElement('textarea');
                textarea.value = text;
                textarea.setAttribute('readonly', 'readonly');
                textarea.style.position = 'fixed';
                textarea.style.opacity = '0';
                document.body.appendChild(textarea);
                textarea.select();

                try {
                    var ok = document.execCommand('copy');
                    document.body.removeChild(textarea);
                    if (ok) {
                        resolve();
                    } else {
                        reject(new Error('Clipboard copy command failed'));
                    }
                } catch (err) {
                    document.body.removeChild(textarea);
                    reject(err);
                }
            });
        }

        $root.on('click', '[data-role="ls-run-scan"]', function () {
            var $button = $(this);
            var originalLabel = $button.text();

            $button.prop('disabled', true).text('Scanning...');
            showToast('Running passive read-only security scan...', 'info');

            $.ajax({
                url: config.scanUrl,
                type: 'POST',
                dataType: 'json',
                data: {
                    form_key: window.FORM_KEY || ''
                }
            }).done(function (response) {
                if (response && response.success) {
                    showToast(
                        'Scan completed (' + (response.overall_status || 'DONE') + '). Refreshing snapshot...',
                        'pass'
                    );
                    window.setTimeout(function () {
                        window.location.reload();
                    }, 500);
                    return;
                }

                var errorMsg = (response && response.message)
                    ? response.message
                    : 'Scan failed. Check var/log/locksonar.log.';
                showToast(errorMsg, 'fail');
                $button.prop('disabled', false).text(originalLabel);
            }).fail(function (jqXHR) {
                var msg = 'Scan request failed (HTTP ' + (jqXHR.status || 'error') + ').';
                if (jqXHR.responseJSON && jqXHR.responseJSON.message) {
                    msg = jqXHR.responseJSON.message;
                }
                showToast(msg, 'fail');
                $button.prop('disabled', false).text(originalLabel);
            });
        });

        function handleCopyBrief(url, label, $button) {
            var originalLabel = $button.text();
            $button.prop('disabled', true).text('Preparing...');

            $.ajax({
                url: url,
                type: 'GET',
                dataType: 'text'
            }).done(function (content) {
                copyTextToClipboard(content).then(function () {
                    showToast(label + ' copied to clipboard.', 'pass');
                }).catch(function () {
                    showToast('Clipboard access was blocked by the browser. Open the export endpoint directly.', 'fail');
                }).finally(function () {
                    $button.prop('disabled', false).text(originalLabel);
                });
            }).fail(function () {
                showToast('Unable to load ' + label + '. Run a scan first.', 'fail');
                $button.prop('disabled', false).text(originalLabel);
            });
        }

        $root.on('click', '[data-role="ls-copy-brief-md"]', function () {
            handleCopyBrief(config.briefMarkdownUrl, 'Technical Brief (Markdown)', $(this));
        });

        $root.on('click', '[data-role="ls-copy-brief-json"]', function () {
            handleCopyBrief(config.briefJsonUrl, 'Technical Brief (JSON)', $(this));
        });
    };
});
