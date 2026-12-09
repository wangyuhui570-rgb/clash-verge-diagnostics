import { Box, Button, Stack, Switch, Typography } from '@mui/material'
import { useLockFn } from 'ahooks'
import { useTranslation } from 'react-i18next'
import useSWR from 'swr'

import {
  choosePrivateDiagnosticsFolder,
  getPrivateDiagnosticsStatus,
  setPrivateDiagnosticsEnabled,
} from '@/services/cmds'
import { mutate } from '@/services/mutate'

const KEY = 'private-connection-diagnostics'

const SettingPrivateDiagnostics = () => {
  const { t } = useTranslation()
  const { data, mutate: updateStatus } = useSWR(
    KEY,
    getPrivateDiagnosticsStatus,
    { refreshInterval: 5000, shouldRetryOnError: false },
  )

  const choose = useLockFn(async () => {
    try {
      const result = await mutate(choosePrivateDiagnosticsFolder, { id: KEY })
      if (result.ok) await updateStatus(result.value, false)
    } catch {
      // The shared intent funnel reports the failure.
    }
  })

  const setEnabled = useLockFn(async (enabled: boolean) => {
    try {
      const result = await mutate(() => setPrivateDiagnosticsEnabled(enabled), {
        id: KEY,
      })
      if (result.ok) await updateStatus(result.value, false)
    } catch {
      // The shared intent funnel reports the failure.
    }
  })

  const statusLabel = {
    off: t('settings.privateDiagnostics.status.off'),
    waiting: t('settings.privateDiagnostics.status.waiting'),
    sampling: t('settings.privateDiagnostics.status.sampling'),
    saved: t('settings.privateDiagnostics.status.saved'),
    coreUnavailable: t('settings.privateDiagnostics.status.coreUnavailable'),
    writeError: t('settings.privateDiagnostics.status.writeError'),
  }

  return (
    <Box sx={{ p: 2 }}>
      <Stack spacing={1.25}>
        <Stack
          direction="row"
          sx={{ alignItems: 'center', justifyContent: 'space-between' }}
        >
          <Typography variant="subtitle1">
            {t('settings.privateDiagnostics.title')}
          </Typography>
          <Switch
            checked={data?.enabled ?? false}
            disabled={!data?.folder}
            onChange={(_, checked) => void setEnabled(checked)}
            slotProps={{
              input: { 'aria-label': t('settings.privateDiagnostics.title') },
            }}
          />
        </Stack>
        <Typography variant="body2" color="text.secondary">
          {t('settings.privateDiagnostics.description')}
        </Typography>
        <Typography variant="body2" color="text.secondary">
          {t('settings.privateDiagnostics.privacy')}
        </Typography>
        <Stack direction="row" spacing={1} sx={{ alignItems: 'center' }}>
          <Button variant="outlined" size="small" onClick={() => void choose()}>
            {t('settings.privateDiagnostics.choose')}
          </Button>
          <Typography
            variant="body2"
            title={data?.folder ?? undefined}
            sx={{ overflowWrap: 'anywhere' }}
          >
            {data?.folder ?? t('settings.privateDiagnostics.noFolder')}
          </Typography>
        </Stack>
        <Typography
          variant="caption"
          component="div"
          sx={{ overflowWrap: 'anywhere' }}
        >
          {statusLabel[data?.status as keyof typeof statusLabel] ??
            statusLabel.off}
          {data?.file_name ? ` · ${data.file_name}` : ''}
          {data?.last_export
            ? ` · ${new Date(data.last_export).toLocaleString()}`
            : ''}
        </Typography>
      </Stack>
    </Box>
  )
}

export default SettingPrivateDiagnostics
