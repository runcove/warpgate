<script lang="ts" generics="T">
    import { Alert } from '@sveltestrap/sveltestrap'
    import type { Snippet } from 'svelte'
    import DelayedSpinner from './DelayedSpinner.svelte'
    import { stringifyError } from './errors'

    let {
        promise,
        value = $bindable(),
        children,
    }: {
        promise: Promise<T>
        /**
         * Bind this to the variable holding the loaded value to keep the
         * children snippet in sync when the page later reassigns it —
         * otherwise the snippet only sees the value the promise resolved to.
         */
        value?: T
        children?: Snippet<[T]>
    } = $props()

    let loaded = $state(false)
    let resolved = $state(false)
    let error: string | undefined = $state()

    // "resolved" guards against rendering before the value is set, since on
    // rejection `loaded` becomes true before the async stringifyError lands.
    const currentValue = $derived(value as T)

    $effect(() => {
        // An earlier promise may still settle after a newer one replaced it.
        let current = true
        loaded = false
        resolved = false
        error = undefined
        promise
            .then(d => {
                if (current) {
                    value = d
                    resolved = true
                }
            })
            .catch(async err => {
                const message = await stringifyError(err)
                if (current) {
                    error = message
                }
            })
            .finally(() => {
                if (current) {
                    loaded = true
                }
            })
        return () => {
            current = false
        }
    })
</script>

{#if !loaded}
    <DelayedSpinner />
{:else if error}
    <Alert color="danger">
        {error}
    </Alert>
{:else if resolved}
    {@render children?.(currentValue)}
{/if}
