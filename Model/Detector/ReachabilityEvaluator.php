<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Detector;

use Kadvora\LockSonar\Api\Data\Finding;
use Magento\Framework\Module\FullModuleList;
use Magento\Framework\Module\ModuleListInterface;

class ReachabilityEvaluator
{
    public function __construct(
        private readonly ModuleListInterface $enabledModuleList,
        private readonly FullModuleList $fullModuleList
    ) {
    }

    /**
     * Evaluates reachability for affected_modules against enabled/installed Magento modules.
     *
     * Rules:
     * - If affected_modules is empty => ACTIVE_EXPOSURE
     * - If at least one affected module is active (1) => ACTIVE_EXPOSURE
     * - If all affected modules are installed and disabled (0) => MITIGATED_BY_DISABLED_MODULE
     *
     * @param list<string> $affectedModules
     * @param array<string, int>|null $moduleStatesOverride Optional map of moduleName => 1 (enabled) | 0 (disabled)
     */
    public function evaluate(array $affectedModules, ?array $moduleStatesOverride = null): string
    {
        $modules = array_values(array_filter(
            array_map('trim', $affectedModules),
            static fn (string $name): bool => $name !== ''
        ));

        if ($modules === []) {
            return Finding::STATUS_ACTIVE_EXPOSURE;
        }

        $installedDisabledCount = 0;
        foreach ($modules as $moduleName) {
            if ($moduleStatesOverride !== null) {
                if (array_key_exists($moduleName, $moduleStatesOverride)) {
                    if ($moduleStatesOverride[$moduleName] === 1) {
                        return Finding::STATUS_ACTIVE_EXPOSURE;
                    }
                    $installedDisabledCount++;
                }
                continue;
            }

            if ($this->enabledModuleList->has($moduleName)) {
                return Finding::STATUS_ACTIVE_EXPOSURE;
            }

            if ($this->fullModuleList->has($moduleName)) {
                $installedDisabledCount++;
            }
        }

        if ($installedDisabledCount === count($modules)) {
            return Finding::STATUS_MITIGATED_BY_DISABLED_MODULE;
        }

        if ($installedDisabledCount > 0) {
            return Finding::STATUS_MITIGATED_BY_DISABLED_MODULE;
        }

        return Finding::STATUS_NOT_APPLICABLE;
    }
}
