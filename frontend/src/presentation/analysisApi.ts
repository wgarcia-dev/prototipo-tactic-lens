import {api as request, mutate as write} from '../auth/client'
import {analysisPresentation} from './analysisText'

export {ApiError,apiBlob} from '../auth/client'

export async function api<T>(path:string, options?:RequestInit):Promise<T> {
  return analysisPresentation(await request<T>(path,options))
}

export async function mutate<T>(path:string, data?:unknown, method?:string):Promise<T> {
  return analysisPresentation(await write<T>(path,data,method))
}
