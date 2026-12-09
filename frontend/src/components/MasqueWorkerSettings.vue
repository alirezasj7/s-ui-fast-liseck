<template>
  <v-form @submit.prevent="deploy">
    <v-alert
      class="mb-4"
      type="info"
      variant="tonal"
      :text="$t('masqueWorker.setupHint')"
    />
    <v-row>
      <v-col
        cols="12"
        md="6"
      >
        <v-text-field
          v-model.trim="form.accountId"
          label="Cloudflare Account ID"
          autocomplete="off"
          :disabled="busy"
          required
        />
      </v-col>
      <v-col
        cols="12"
        md="6"
      >
        <v-text-field
          v-model.trim="apiToken"
          :label="$t('masqueWorker.token')"
          type="password"
          autocomplete="off"
          :disabled="busy"
          required
        />
      </v-col>
    </v-row>
    <v-text-field
      v-model.trim="form.panelUrl"
      :label="$t('masqueWorker.panelUrl')"
      type="url"
      :disabled="busy"
      required
    />
    <v-select
      v-model="form.relayPanelInbound"
      :items="inboundChoices"
      :label="$t('masqueWorker.relayPanelInbound')"
      :hint="$t('masqueWorker.relayHint')"
      persistent-hint
      :disabled="busy"
    />
    <v-select
      v-model="form.relayWarpInbound"
      :items="inboundChoices"
      :label="$t('masqueWorker.relayWarpInbound')"
      :disabled="busy"
    />
    <v-select
      v-model="form.spectrumInbound"
      :items="inboundChoices"
      :label="$t('masqueWorker.spectrumInbound')"
      :disabled="busy"
    />
    <template v-if="form.spectrumInbound">
      <v-alert
        class="mb-4"
        variant="tonal"
        :text="$t('masqueWorker.spectrumHint')"
      />
      <v-row>
        <v-col
          cols="12"
          md="8"
        >
          <v-text-field
            v-model.trim="form.spectrumHost"
            :label="$t('masqueWorker.spectrumHost')"
            :disabled="busy"
            required
          />
        </v-col>
        <v-col
          cols="12"
          md="4"
        >
          <v-text-field
            v-model.number="form.spectrumPort"
            :label="$t('masqueWorker.spectrumPort')"
            :disabled="busy"
            type="number"
            min="1"
            max="65535"
            required
          />
        </v-col>
      </v-row>
    </template>
    <v-btn
      type="submit"
      color="primary"
      prepend-icon="mdi-cloud-upload-outline"
      :loading="busy"
      :disabled="!form.accountId || !apiToken || !form.panelUrl"
    >
      {{ $t('masqueWorker.deploy') }}
    </v-btn>
    <v-alert
      v-if="deployed.url"
      class="mt-4"
      type="success"
      variant="tonal"
      :title="$t('masqueWorker.workerName', { name: deployed.name })"
      :text="deployed.url"
    />
  </v-form>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import HttpUtils from '@/plugins/httputil'
import Data from '@/store/modules/data'
import type { MasqueWorkerSettings } from '@/types/masqueWorker'

const { t } = useI18n()
const form = ref({
  accountId: '',
  panelUrl: new URL((window as Window & { BASE_URL?: string }).BASE_URL ?? '/', window.location.origin).href,
  spectrumInbound: 0,
  spectrumHost: '',
  spectrumPort: 443,
  relayPanelInbound: 0,
  relayWarpInbound: 0,
})
const deployed = ref({ name: '', url: '' })
const apiToken = ref('')
const busy = ref(false)
const inboundChoices = computed(() => [
  { title: t('masqueWorker.downloadOnly'), value: 0 },
  ...(Data().inbounds ?? [])
    .filter(inbound => inbound.type === 'masque' && inbound.enable !== false &&
      'http_version' in inbound && inbound.http_version === 2)
    .map(inbound => ({ title: inbound.tag, value: inbound.id })),
])

function showSettings(settings: MasqueWorkerSettings) {
  deployed.value = { name: settings.name, url: settings.url }
  form.value = {
    accountId: settings.accountId,
    panelUrl: settings.panelUrl,
    spectrumInbound: settings.spectrumInbound,
    spectrumHost: settings.spectrumHost,
    spectrumPort: settings.spectrumPort || 443,
    relayPanelInbound: settings.relayPanelInbound || 0,
    relayWarpInbound: settings.relayWarpInbound || 0,
  }
}

onMounted(async () => {
  busy.value = true
  const response = await HttpUtils.get<MasqueWorkerSettings>('api/masqueWorker')
  if (response.success && response.obj?.url) showSettings(response.obj)
  busy.value = false
})

async function deploy() {
  if (busy.value) return
  busy.value = true
  const data = { ...form.value, apiToken: apiToken.value }
  apiToken.value = ''
  try {
    const response = await HttpUtils.post<MasqueWorkerSettings>('api/deployMasqueWorker', data, {
      headers: { 'Content-Type': 'application/json' },
    })
    if (response.success && response.obj) showSettings(response.obj)
  } finally {
    busy.value = false
  }
}
</script>
