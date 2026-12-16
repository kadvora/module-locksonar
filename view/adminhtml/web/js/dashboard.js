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

        /* Interactive Findings Table Sorting & Filtering (Strict-CSP safe) */
        var $tbody = $root.find('[data-role="ls-findings-tbody"]');
        var $sortButtons = $root.find('[data-role="ls-sort"]');
        var $sortLabel = $root.find('[data-role="ls-sort-label"]');
        var $filterButtons = $root.find('[data-role="ls-filter"]');
        var $countPill = $root.find('[data-role="ls-findings-count"]');
        var currentSortKey = 'priority';
        var currentSortDir = 'desc';

        function compareRows(rowA, rowB, sortKey, sortDir) {
            var $a = $(rowA);
            var $b = $(rowB);
            var mult = sortDir === 'asc' ? 1 : -1;
            var diff = 0;

            if (sortKey === 'priority') {
                var rankA = parseInt($a.attr('data-priority-rank'), 10) || 9999;
                var rankB = parseInt($b.attr('data-priority-rank'), 10) || 9999;
                /* priority-rank 1 is highest risk, so desc = 1..N, asc = N..1 */
                diff = sortDir === 'desc' ? (rankA - rankB) : (rankB - rankA);
            } else if (sortKey === 'seq') {
                var seqA = parseInt($a.attr('data-seq-order'), 10) || 9999;
                var seqB = parseInt($b.attr('data-seq-order'), 10) || 9999;
                /* Always keep non-chain items (9999) after chain items regardless of asc/desc */
                if (seqA === 9999 && seqB !== 9999) {
                    return 1;
                }
                if (seqB === 9999 && seqA !== 9999) {
                    return -1;
                }
                diff = (seqA - seqB) * mult;
            } else if (sortKey === 'status') {
                var stA = parseInt($a.attr('data-status-rank'), 10) || 99;
                var stB = parseInt($b.attr('data-status-rank'), 10) || 99;
                diff = (stA - stB) * mult;
            } else if (sortKey === 'exposure') {
                var expA = parseInt($a.attr('data-exposure-days'), 10);
                var expB = parseInt($b.attr('data-exposure-days'), 10);
                if (isNaN(expA)) {
                    expA = -1;
                }
                if (isNaN(expB)) {
                    expB = -1;
                }
                /* Keep unexposed rows (-1) at bottom */
                if (expA < 0 && expB >= 0) {
                    return 1;
                }
                if (expB < 0 && expA >= 0) {
                    return -1;
                }
                diff = (expA - expB) * mult;
            }

            if (diff !== 0) {
                return diff;
            }

            /* Stable deterministic tiebreaker: default priority rank */
            var tieA = parseInt($a.attr('data-priority-rank'), 10) || 9999;
            var tieB = parseInt($b.attr('data-priority-rank'), 10) || 9999;
            return tieA - tieB;
        }

        function updateSortLabel(label, sortKey, sortDir) {
            if (!$sortLabel.length) {
                return;
            }
            var suffix = sortDir === 'asc' ? 'Ascending' : 'Descending';
            if (sortKey === 'priority') {
                suffix = sortDir === 'desc' ? 'Highest first' : 'Lowest first';
            } else if (sortKey === 'seq') {
                suffix = sortDir === 'asc' ? 'Apply order #1 first' : 'Reverse order';
            } else if (sortKey === 'status') {
                suffix = sortDir === 'asc' ? 'Active first' : 'Mitigated first';
            }
            $sortLabel.text(label + ' (' + suffix + ')');
        }

        $root.on('click', '[data-role="ls-sort"]', function () {
            if (!$tbody.length) {
                return;
            }

            var $btn = $(this);
            var key = $btn.attr('data-sort-key') || 'priority';
            var defaultDir = $btn.attr('data-default-dir') || 'desc';
            var label = $btn.attr('data-label') || key;

            if (currentSortKey === key) {
                currentSortDir = currentSortDir === 'asc' ? 'desc' : 'asc';
            } else {
                currentSortKey = key;
                currentSortDir = defaultDir;
            }

            var rows = $tbody.children('[data-role="ls-finding-row"]').get();
            rows.sort(function (a, b) {
                return compareRows(a, b, currentSortKey, currentSortDir);
            });
            $.each(rows, function (_, row) {
                $tbody.append(row);
            });

            $sortButtons.each(function () {
                var $other = $(this);
                $other.removeClass('is-sorted is-asc is-desc');
                $other.closest('th').attr('aria-sort', 'none');
            });

            $btn.addClass('is-sorted ' + (currentSortDir === 'asc' ? 'is-asc' : 'is-desc'));
            $btn.closest('th').attr('aria-sort', currentSortDir === 'asc' ? 'ascending' : 'descending');
            updateSortLabel(label, currentSortKey, currentSortDir);
        });

        $root.on('click', '[data-role="ls-filter"]', function () {
            if (!$tbody.length) {
                return;
            }

            var $btn = $(this);
            var filter = $btn.attr('data-filter') || 'all';
            var total = parseInt($countPill.attr('data-total'), 10) || 0;
            var visible = 0;

            $filterButtons.each(function () {
                var $other = $(this);
                var active = $other.is($btn);
                $other.toggleClass('is-active', active).attr('aria-pressed', active ? 'true' : 'false');
            });

            $tbody.children('[data-role="ls-finding-row"]').each(function () {
                var $row = $(this);
                var show = true;
                if (filter === 'active') {
                    show = $row.attr('data-filter-active') === '1';
                } else if (filter === 'critical') {
                    show = $row.attr('data-filter-critical') === '1';
                } else if (filter === 'mitigated') {
                    show = $row.attr('data-filter-mitigated') === '1';
                }

                if (show) {
                    $row.removeAttr('hidden');
                    visible++;
                } else {
                    $row.attr('hidden', 'hidden');
                }
            });

            var $emptyFilterRow = $tbody.children('[data-role="ls-empty-filter-row"]');
            if ($emptyFilterRow.length) {
                if (visible === 0) {
                    $emptyFilterRow.removeAttr('hidden');
                } else {
                    $emptyFilterRow.attr('hidden', 'hidden');
                }
            }

            if ($countPill.length) {
                $countPill.text(
                    filter === 'all'
                        ? (total + ' finding(s)')
                        : ('Showing ' + visible + ' of ' + total + ' finding(s)')
                );
            }
        });
    };
});
