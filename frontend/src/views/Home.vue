<template>
  <v-container class="pb-0">
    <v-card
      title="Shadowsocks 2022"
      variant="outlined"
      rounded="lg"
      class="mx-auto"
      max-width="720"
    >
      <v-card-text>{{ $t('main.ss2022Setup') }}</v-card-text>
      <v-card-actions>
        <v-btn
          :to="{ name: 'pages.inbounds' }"
          color="primary"
          variant="tonal"
        >
          {{ $t('pages.inbounds') }}
        </v-btn>
      </v-card-actions>
    </v-card>
  </v-container>
  <Main />
</template>

<script lang="ts" setup>
  import Main from '@/components/Main.vue'
</script>
